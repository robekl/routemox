"""Sends this router's journal to a syslog server: messages as in RFC 5424, over TLS (RFC 5425) or TCP (RFC 6587).

It runs on both routers, each for itself, as a user without rights who may only read the journal. The journal is also
what waits while the server is away: only the place in it is written down. Syslog has no receipt for a message (RFC
5425, section 6.3), so the place moves on once the other machine's kernel has confirmed everything and has kept the
connection for a moment. After a connection
that broke, some messages may therefore come twice, and the last ones that the server took but did not read are lost.

systemd starts it again if it ends, and the watch service reads what it says about itself (`STATE`).
"""

import collections
import contextlib
import fcntl
import json
import os
import re
import select
import socket
import ssl
import struct
import subprocess
import termios
import time
import traceback
from pathlib import Path

from routemox import foreign
from routemox.connect import connect as reach

CONFIG = Path("/etc/routemox/logs.json")
UNIT = "routemox-logs"
STATE = Path("/run") / UNIT / "state.json"  # what the page and the timeline say about it
PLACE = Path("/var/lib") / UNIT / "place"
LEVELS = ("error", "warning", "notice", "info", "debug")  # what may be chosen, and RFC 5424, section 6.2.1:
NUMBERS = dict(zip(LEVELS, (3, 4, 5, 6, 7), strict=True))
FIELDS = ("MESSAGE", "PRIORITY", "SYSLOG_FACILITY", "SYSLOG_IDENTIFIER", "_COMM", "_PID")
LONGEST = 8192  # bytes of a message that a server should take (RFC 5425, section 4.3.1)
ANSWER_SECONDS = 15
MOST_AT_ONCE = 200  # messages before the place is written down
WAITS = (1, 2, 5, 15, 30, 60)  # seconds before the next try, the last one for ever
SAY_SECONDS = 5
SAVE_SECONDS = 1
REFUSED_SECONDS = 1  # before the first message: a server that refuses this router mostly does it at once
TRIAL_SECONDS = 3  # see `session`
STEADY_SECONDS = 10  # a connection that lasts so long is a good one, also if there is nothing to send
CHUNK = 65_536
FORM = re.compile(r"[a-z]=[0-9a-f]{1,64}(;[a-z]=[0-9a-f]{1,64}){0,9}")  # of a place (journalctl calls it a cursor)
NO_RIGHT_NAME = 62  # X509_V_ERR_HOSTNAME_MISMATCH (OpenSSL, x509_vfy.h)
NO_RIGHT_ADDRESS = 64  # X509_V_ERR_IP_ADDRESS_MISMATCH


class Trouble(Exception):
    """Why nothing can be sent. The words for each code are in WORDS."""

    def __init__(self, code, said=""):
        self.code, self.said = code, said
        super().__init__(f"{code} {said}".strip())


class Quiet(Trouble):
    """The server closed a connection on which nothing was on its way. Many do that after a while."""


WORDS = {
    "no-answer": "The syslog server does not answer at this address and port.",
    "no-name": "The DNS server does not know the name of the syslog server.",
    "no-tls": "The syslog server answers, but no TLS connection is possible.",
    "wrong-certificate": "The certificate of the syslog server is not accepted.",
    "closed": "The syslog server closed the connection.",
    "stuck": "The syslog server takes no more messages.",
    "no-journal": "The router’s journal cannot be read.",
    "not-running": "The program that sends them does not run.",
    "failed": "Something unexpected happened. The router’s log says more.",
}


def heard(file=STATE):
    """What the program says about itself, for one with more rights: only what has the right form counts."""
    found = foreign.read(file)
    at, since, sent = (foreign.number(found.get(k)) for k in ("at", "since", "sent"))
    problem = found.get("problem")
    if at is None or not (problem is None or (isinstance(problem, str) and problem in WORDS and since is not None)):
        return None
    return {"at": at, "problem": problem, "said": foreign.line(found.get("said"), 200), "since": since, "sent": sent}


# ---- the connection


def context(certificate):
    """certificate: the one to trust, in PEM form, or None for those of the system."""
    trust = ssl.create_default_context(cadata=certificate)
    if certificate:
        # Somebody has compared it. Certificates made at home often lack extensions that Python 3.13 asks for
        # (ssl.VERIFY_X509_STRICT), and that says nothing about who made them
        trust.verify_flags &= ~ssl.VERIFY_X509_STRICT
    return trust


def opened(server, port, seconds):
    try:
        plain = reach((server, port), seconds)  # all its addresses together take no longer
    except socket.gaierror as error:
        raise Trouble("no-name", error.strerror or "") from None
    except OSError as error:
        raise Trouble("no-answer", error.strerror or str(error)) from None
    plain.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    if hasattr(socket, "TCP_USER_TIMEOUT"):  # a server that is gone is noticed soon (tcp(7)). Not on a Mac
        plain.setsockopt(socket.IPPROTO_TCP, socket.TCP_USER_TIMEOUT, int(ANSWER_SECONDS * 1000))
    plain.settimeout(seconds)
    return plain


def connect(server, port, tls=True, certificate=None, seconds=ANSWER_SECONDS):
    plain = opened(server, port, seconds)
    if not tls:
        return plain
    try:
        return context(certificate).wrap_socket(plain, server_hostname=server)
    except ssl.SSLCertVerificationError as error:
        plain.close()
        if certificate and error.verify_code in (NO_RIGHT_NAME, NO_RIGHT_ADDRESS):
            return exactly(server, port, certificate, seconds)
        raise Trouble("wrong-certificate", error.verify_message) from None
    except ssl.SSLError as error:
        plain.close()
        raise Trouble("no-tls", error.reason or "") from None
    except OSError as error:
        plain.close()
        raise Trouble("closed", error.strerror or str(error)) from None


def exactly(server, port, certificate, seconds):
    """The certificate is for another name. That is fine if it is the very one that somebody compared, and not only one
    that was signed with it."""
    trust = context(certificate)
    trust.check_hostname = False
    try:
        found = trust.wrap_socket(opened(server, port, seconds), server_hostname=server)
    except ssl.SSLCertVerificationError as error:  # it has expired, for example
        raise Trouble("wrong-certificate", error.verify_message) from None
    except OSError as error:
        raise Trouble("closed", str(error)) from None
    if found.getpeercert(binary_form=True) != ssl.PEM_cert_to_DER_cert(certificate):
        found.close()
        raise Trouble("wrong-certificate", "It is for another name.")
    return found


def shown(server, port, seconds=ANSWER_SECONDS):
    """(the server's certificate in PEM form, whether the system trusts it for this name), for somebody to compare."""
    try:
        connect(server, port, seconds=seconds).close()
        trusted = True
    except Trouble as trouble:
        if trouble.code != "wrong-certificate":
            raise
        trusted = False
    everything = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    everything.check_hostname, everything.verify_mode = False, ssl.CERT_NONE
    try:
        with opened(server, port, seconds) as plain:
            with everything.wrap_socket(plain, server_hostname=server) as found:
                return ssl.DER_cert_to_PEM_cert(found.getpeercert(binary_form=True)), trusted
    except OSError as error:
        raise Trouble("closed", str(error)) from None


# ---- one message


def message(entry):
    """The text of a journal entry. It can be a list of numbers, if it is not plain text, or nothing, if it is too long
    (journalctl(1), "json")."""
    text = entry.get("MESSAGE")
    if isinstance(text, list):
        if all(isinstance(n, int) and 0 <= n <= 255 for n in text):
            text = bytes(text).decode(errors="replace")
        else:  # the same field several times
            text = " ".join(map(str, text))
    if text is None:
        return "(a message that is too long to be sent)"
    return "".join(c if c.isprintable() else " " for c in str(text)).strip()


def word(text, longest):
    """A name in the header: printable ASCII without spaces, or "-" (RFC 5424, section 6)."""
    return "".join(c if "!" <= c <= "~" else "_" for c in str(text or ""))[:longest] or "-"


def number(value, usual, most):
    return int(value) if isinstance(value, str) and value.isdecimal() and int(value) <= most else usual


def level(entry):
    return number(entry.get("PRIORITY"), 6, 7)


def who(entry):
    return entry.get("SYSLOG_IDENTIFIER") or entry.get("_COMM") or ""


def packed(entry, host, by_length=True):
    """The bytes of one message, with its length before it or a line feed after it (RFC 6587, section 3.4)."""
    at = int(entry["__REALTIME_TIMESTAMP"])
    when = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(at // 1_000_000)) + f".{at % 1_000_000:06}Z"
    kind = number(entry.get("SYSLOG_FACILITY"), 3, 23) * 8 + level(entry)
    head = f"<{kind}>1 {when} {host} {word(who(entry), 48)} {word(entry.get('_PID'), 128)} - - "
    # cut where a letter begins, or the end would not be UTF-8
    data = (head + message(entry)).encode(errors="replace")[:LONGEST].decode(errors="ignore").encode()
    return b"%d %s" % (len(data), data) if by_length else data + b"\n"


# ---- the journal


def newest(run=subprocess.run):
    """The place after everything that is there now."""
    done = run(("journalctl", "--lines=0", "--show-cursor", "--quiet"), capture_output=True, text=True, check=False)
    found = [line.partition(": ")[2] for line in done.stdout.splitlines() if line.startswith("-- cursor: ")]
    return found[0] if found else None


def command(place):
    """Everything from this place on, and then whatever comes. Without a place, what comes from now on. --merge: without
    it, --follow shows only what was written since the last start of the router (journalctl.c, systemd 257.13)."""
    start = (f"--cursor={place}", "--no-tail") if place else ("--lines=0",)
    fields = f"--output-fields={','.join(FIELDS)}"
    return ("journalctl", "--follow", "--merge", "--quiet", "--no-pager", "--output=json", fields, *start)


class Journal:
    """The entries after a place, as they come."""

    def __init__(self, place, start=subprocess.Popen):
        self.place, self.first = place, bool(place)
        self.child = start(command(place), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        os.set_blocking(self.child.stdout.fileno(), False)
        self.rest, self.lines = b"", []
        self.gap = False  # was the entry at the place gone already?
        self.over = False  # journalctl has ended

    def fileno(self):
        return self.child.stdout.fileno()

    def take(self, most):
        """Up to `most` entries that are there now. It never waits."""
        if self.over and not self.lines:
            raise Trouble("no-journal")
        while len(self.lines) < most and not self.over:
            try:
                data = os.read(self.fileno(), 65536)
            except BlockingIOError:
                break
            if not data:  # first what was read
                self.over = True
                break
            *whole, self.rest = (self.rest + data).split(b"\n")
            self.lines += whole
        taken, self.lines = self.lines[:most], self.lines[most:]
        return [e for e in map(self.entry, taken) if e]

    def entry(self, line):
        try:
            entry = json.loads(line)
        except (ValueError, RecursionError):
            return None
        if not isinstance(entry, dict) or not isinstance(entry.get("__CURSOR"), str):
            return None
        if self.first:  # it was sent already, if it is still the same one (journalctl(1), "--cursor=")
            self.first = False
            if entry["__CURSOR"] == self.place:
                return None
            self.gap = True
        return entry if str(entry.get("__REALTIME_TIMESTAMP", "")).isdecimal() else None

    def more(self):
        return bool(self.lines) or self.over

    def close(self):
        self.child.terminate()
        with contextlib.suppress(subprocess.TimeoutExpired):
            self.child.wait(5)
        self.child.stdout.close()


# ---- sending


def waiting(connection):
    """How many bytes the other machine has not confirmed yet (tcp(7), SIOCOUTQ)"""
    return struct.unpack("i", fcntl.ioctl(connection.fileno(), termios.TIOCOUTQ, bytes(4)))[0]


def ended(connection):
    """A syslog server says nothing. So if there is something to read, it is the end of the connection, or belongs to
    TLS itself."""
    connection.setblocking(False)
    try:
        return connection.recv(4096) == b""
    except (ssl.SSLWantReadError, ssl.SSLWantWriteError, BlockingIOError):
        return False
    finally:
        connection.settimeout(ANSWER_SECONDS)


class Sender:
    def __init__(self, config, place=PLACE, state=STATE, clock=time.time):
        self.config, self.file, self.state, self.clock = config, place, state, clock
        self.place = self.saved = self.read_place()
        self.saved_at = 0
        self.lost = self.place is None and self.file.exists()  # a damaged file: nobody knows what is missing
        self.about = {"problem": None, "said": "", "since": None, "sent": None}
        self.told = 0
        self.worked = False  # did the last connection do what it should?

    def read_place(self):
        try:
            text = self.file.read_text().strip()
        except (OSError, ValueError):
            return None
        return text if FORM.fullmatch(text) else None

    def save(self, now=False):
        """Once a second at most, unless it is for the last time. A full disk is no reason to stop sending."""
        if self.place == self.saved or not (now or abs(time.monotonic() - self.saved_at) >= SAVE_SECONDS):
            return
        new = self.file.with_name(f"{self.file.name}.new")
        with contextlib.suppress(OSError):
            with new.open("w") as file:
                file.write(self.place)
                file.flush()
                os.fsync(file.fileno())  # or a power cut leaves an empty file
            new.replace(self.file)
            self.saved, self.saved_at = self.place, time.monotonic()

    def say(self, now, **what):
        """For the page and the timeline: at once if something changed, and otherwise every few seconds."""
        before, self.about = self.about, {**self.about, **what}
        same = all(before[k] == self.about[k] for k in ("problem", "since"))
        if same and 0 <= now - self.told < SAY_SECONDS:
            return
        self.told = now
        with contextlib.suppress(OSError):
            new = self.state.with_name(f"{self.state.name}.new")
            new.write_text(json.dumps({**self.about, "at": now}))
            new.replace(self.state)

    def trouble(self, trouble):
        """One line when it begins, because what is written here is sent later too. One trouble may follow another: it
        lasts since the first."""
        now, before = self.clock(), self.about
        if not before["problem"]:
            print(f"not sending: {trouble}", flush=True)
        since = before["since"] if before["problem"] else now
        self.say(now, problem=trouble.code, said=trouble.said[:200], since=since)

    def good(self):
        """Something arrived, or the connection has lasted. That it was made says little: with TLS 1.3, a server
        refuses only afterward, and something in front of it may take every connection."""
        self.worked = True
        if self.about["problem"] or not self.about["since"]:
            if self.about["problem"]:
                print("sending again", flush=True)
            self.say(self.clock(), problem=None, said="", since=self.clock())

    def wanted(self, entry):
        return level(entry) <= NUMBERS[self.config["least"]] and who(entry) not in self.config["leave_out"]

    def settle(self, connection):
        """Wait until all of it has arrived. A slow server has time, as long as it takes something."""
        left, end = None, 0
        while now := waiting(connection):
            if left is None or now < left:
                left, end = now, time.monotonic() + ANSWER_SECONDS
            if ended(connection):  # then nothing will be confirmed any more
                raise Trouble("closed")
            if time.monotonic() > end:
                raise Trouble("stuck")
            time.sleep(0.02)

    def session(self, connection, journal):
        """Send what comes, until something goes wrong.

        The other machine confirms what it got before the program there has looked at it, and that one may still refuse
        the router: a server that wants a certificate from it does so after the connection was made (TLS 1.3), and a
        proxy may notice only then that there is no server behind it. So what arrived counts only if the connection is
        still there a moment later. Otherwise it is sent again."""
        host, by_length, began = self.config["host"], self.config["framing"] == "length", time.monotonic()
        on_trial, lost = collections.deque(), self.lost  # [(when it was confirmed, the place, was anything sent?)]
        if select.select([connection], [], [], REFUSED_SECONDS)[0] and ended(connection):
            raise Trouble("closed")
        while True:
            wait = SAY_SECONDS if not on_trial else max(0, on_trial[0][0] + TRIAL_SECONDS - time.monotonic())
            select.select([journal, connection], [], [], 0 if journal.more() else min(wait, SAY_SECONDS))
            if ended(connection):
                working = self.about["since"] and not self.about["problem"]
                raise (Quiet if working and not any(something for *_, something in on_trial) else Trouble)("closed")
            entries = journal.take(MOST_AT_ONCE)
            out = [packed(e, host, by_length) for e in entries if self.wanted(e)]
            if journal.gap or lost:
                out.insert(0, packed(self.notice(entries), host, by_length))
                journal.gap = lost = False
            data = b"".join(out)
            for start in range(0, len(data), CHUNK):  # the limit for an answer counts for each
                connection.sendall(data[start : start + CHUNK])
            if out:
                self.settle(connection)
            if entries or out:
                on_trial.append((time.monotonic(), entries[-1]["__CURSOR"] if entries else None, bool(out)))
            sent = self.passed(on_trial)
            self.save()
            if sent or time.monotonic() - began >= STEADY_SECONDS:
                self.good()
            self.say(self.clock(), **({"sent": self.clock()} if sent else {}))

    def passed(self, on_trial):
        """What was confirmed long enough ago counts now. Was anything of it sent?"""
        sent = False
        while on_trial and time.monotonic() - on_trial[0][0] >= TRIAL_SECONDS:
            _, place, something = on_trial.popleft()
            self.place, self.lost = place or self.place, self.lost and not something
            sent = sent or something
        return sent

    def notice(self, entries):
        at = entries[0]["__REALTIME_TIMESTAMP"] if entries else str(int(self.clock() * 1_000_000))
        text = "Older messages are missing: the journal no longer had them, or this router lost its place in it"
        return {"MESSAGE": text, "PRIORITY": "4", "SYSLOG_IDENTIFIER": UNIT, "__REALTIME_TIMESTAMP": at}

    def once(self):
        c = self.config
        connection = connect(c["server"], c["port"], c["protocol"] == "tls", c.get("certificate"))
        with connection:
            journal = Journal(self.place)
            try:
                self.session(connection, journal)
            finally:
                journal.close()
                self.save(now=True)

    def forever(self, sleep=time.sleep):
        self.say(self.clock())  # it runs, and is connecting
        if not self.place:  # only what happens from now on: nobody expects a year of old messages
            self.place = newest()
            self.save(now=True)
        tries = 0
        while True:
            began = time.monotonic()
            try:
                self.once()
            except (Trouble, OSError) as error:  # OSError: in the middle of sending
                if self.worked or isinstance(error, Quiet):
                    if not self.worked:  # a server that closes soon is not asked without a pause
                        self.pause(WAITS[0], sleep)
                    self.worked, tries = False, 0
                    continue
                self.trouble(error if isinstance(error, Trouble) else Trouble("closed", error.strerror or str(error)))
            except Exception as error:  # noqa: BLE001 - systemd would only start it again, with the same result
                if self.about["problem"] != "failed":
                    at = error.__traceback__ and traceback.extract_tb(error.__traceback__)[-1]
                    where = at and f"{at.filename}:{at.lineno}"
                    print(f"{type(error).__name__} {error} in {where}", flush=True)
                self.trouble(Trouble("failed", f"{type(error).__name__} {error}"))
            tries = 0 if time.monotonic() - began > WAITS[-1] else tries
            self.pause(WAITS[min(tries, len(WAITS) - 1)], sleep)
            tries += 1

    def pause(self, seconds, sleep):
        """The state goes on being written: its age says that this program runs."""
        while seconds > 0:
            sleep(min(seconds, SAY_SECONDS))
            seconds -= SAY_SECONDS
            self.say(self.clock())


if __name__ == "__main__":
    Sender(json.loads(CONFIG.read_text())).forever()
