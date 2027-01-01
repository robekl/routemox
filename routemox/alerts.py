"""Email about what happened: failovers, outages, faults.

Each router mails the events that it wrote into the timeline itself, straight to the email provider. So an alert does
not depend on the other router. Without internet, it waits until there is some.

What was mailed is kept on the disk, so a restart neither loses nor repeats an event. The connection may break after
the provider took a mail and before it said so. Nobody can know that then (RFC 5321, section 4.5.3.2.6). The same mail
is sent again with the same Message-ID, so that a mailbox can drop the second one, and after MOST_UNSURE times no more.

All of this happens in a thread: a slow provider must not make this router look silent.
"""

import contextlib
import json
import re
import secrets
import smtplib
import ssl
import threading
import time
from dataclasses import dataclass
from email.headerregistry import Address
from email.message import EmailMessage
from email.policy import SMTP as LINES
from email.utils import format_datetime, localtime

from routemox import event_text
from routemox.change import EMAIL_LOGIN
from routemox.generate.common import hostname
from routemox.machine import read_json, write
from routemox.settings import ADDRESS
from routemox.timeline import GROUP, read

STATE = "alerts.json"
ONLY = {"device": ("device-new",)}  # phones come and go all day
ALSO = {"recovery-used": "account"}  # perhaps by somebody else. There are few codes, so few mails

LOOK_SECONDS = 5
COLLECT_SECONDS = 60  # a failover is several events. They come in one mail
MOST_PER_HOUR = 6  # what happens beyond that comes in the next one
AGAIN_SECONDS = 60  # after no answer, which is usual during an outage
LATER_SECONDS = 300  # after "try again later" (RFC 5321, section 4.2.1: codes from 400 to 499)
REFUSED_SECONDS = 3600  # providers may lock an account after many wrong logins
SILENT_SECONDS = 900  # without an answer for so long, it is a problem to show
TIMEOUT_SECONDS = 20  # for each answer, but not for the one that a mail was taken:
TAKEN_SECONDS = 600  # a shorter one makes a mail arrive several times (RFC 5321, section 4.5.3.2.6)
MOST_UNSURE = 3  # so many times a mail is sent whose arrival nobody confirms
TEST_SECONDS = 12  # the whole test. The page waits 20 seconds for an answer (server.js)
LISTED = 100
SUBJECT_LENGTH = 150


class Trouble(Exception):
    """code: see WORDS. said: the provider's own words."""

    def __init__(self, code, said="", wait=REFUSED_SECONDS):
        super().__init__(code, said)
        self.code, self.said, self.wait = code, said, wait


WORDS = {
    "no-login": "No login for the email provider is saved.",
    "no-answer": "The email provider does not answer.",
    "no-tls": "The email provider does not offer TLS on this port. Try 587 or 465.",
    "bad-certificate": "The email provider’s certificate is not valid for this name.",
    "login-refused": "The email provider refused the user name or password. Many need a separate app password.",
    "sender-refused": "The email provider refused the sender’s address. Under “Advanced options”, enter one of yours.",
    "recipient-refused": "The email provider refused the address to send to.",
    "mail-refused": "The email provider refused the message.",
    "some-refused": "The email provider refused some of the addresses to send to.",
    "unconfirmed": "The email provider did not confirm the last message, so it may be missing.",
    "failed": "Something went wrong in the router. Its log says more.",
}
LASTING = ("some-refused", "unconfirmed")


def login(site, folder):
    """(user, password)"""
    try:
        provider, _, words = (folder / EMAIL_LOGIN).read_text().rstrip("\n").partition(" ")
    except FileNotFoundError:
        provider = words = ""
    if not words or provider != "[{}]:{}".format(*site.email_provider):
        raise Trouble("no-login")
    user, _, password = words.partition(":")
    return user, password


def one_line(text):
    return " ".join("".join(c if c.isprintable() else " " for c in text).split())


def words_of(error):
    code, said = getattr(error, "smtp_code", None), getattr(error, "smtp_error", "")
    said = said.decode(errors="replace") if isinstance(said, bytes) else str(said)
    return one_line(f"{code or ''} {said}")[:300]


def refused(code, error):
    status = getattr(error, "smtp_code", 0)
    if isinstance(error, smtplib.SMTPRecipientsRefused):
        status, said = next(iter(error.recipients.values()))
        error = smtplib.SMTPResponseException(status, said)
    return Trouble(code, words_of(error), LATER_SECONDS if 400 <= status < 500 else REFUSED_SECONDS)


def sign_in(server, account):
    """smtplib tries one method after the other. It forgets that one was refused if the next gets no answer."""
    auth, refusals = server.auth, []

    def one(*method, **more):
        try:
            return auth(*method, **more)
        except smtplib.SMTPAuthenticationError as error:
            refusals.append(error)
            raise

    server.auth = one
    try:
        server.login(*account)
    except smtplib.SMTPServerDisconnected:
        if refusals:
            raise refusals[-1] from None
        raise


@contextlib.contextmanager
def provider(site, router, account):
    """A connection that is encrypted, to a server that proved its name, and signed in."""
    host, port = site.email_provider
    context, me = ssl.create_default_context(), f"{hostname(router)}.{site.domain}"
    server, step = None, "mail-refused"
    try:
        if port == 465:
            server = smtplib.SMTP_SSL(host, port, me, timeout=TIMEOUT_SECONDS, context=context)
        else:
            server = smtplib.SMTP(host, port, me, timeout=TIMEOUT_SECONDS)
            step = "no-tls"
            server.starttls(context=context)
        step = "no-answer"
        server.ehlo_or_helo_if_needed()  # `login` would do it, but nothing is refused yet
        step = "login-refused"
        sign_in(server, account)
        step = "mail-refused"
        yield server
        with contextlib.suppress(OSError):  # what was sent has arrived all the same
            server.quit()
    # most of these are OSErrors too, so the order counts
    except smtplib.SMTPAuthenticationError as error:
        raise refused("login-refused", error) from error
    except smtplib.SMTPSenderRefused as error:
        raise refused("sender-refused", error) from error
    except smtplib.SMTPRecipientsRefused as error:
        raise refused("recipient-refused", error) from error
    except smtplib.SMTPResponseException as error:
        raise refused(step, error) from error
    except smtplib.SMTPServerDisconnected as error:
        # Some hang up after a wrong password. Trying it again every minute may lock the account. Silence is not that:
        # smtplib raises the same for it, while it handles the timeout.
        if step == "login-refused" and not isinstance(error.__context__, TimeoutError):
            raise Trouble(step, str(error)) from error
        raise Trouble("no-answer", str(error), AGAIN_SECONDS) from error
    except smtplib.SMTPException as error:  # the server cannot do what this step needs
        raise Trouble(step, str(error)) from error
    except ssl.SSLCertVerificationError as error:
        raise Trouble("bad-certificate", error.verify_message) from error
    except ssl.SSLError as error:
        raise Trouble("no-tls", str(error)) from error
    except OSError as error:
        raise Trouble("no-answer", str(error), AGAIN_SECONDS) from error
    finally:
        if server:
            server.close()


def nothing(*_):
    pass


def transfer(server, mail, sender, to, before, patience):
    """One mail (RFC 5321, section 3.3). smtplib's `send_message` does not tell when the text goes out: only from then
    on may the provider have the mail. Returns the addresses that were refused, with the answers."""
    # of a code that is not in the RFC, only the first digit counts (section 4.3.2)
    code, said = server.mail(sender)
    if code // 100 != 2:
        raise smtplib.SMTPSenderRefused(code, said, sender)
    missing = {one: answer for one in to if (answer := server.rcpt(one))[0] // 100 != 2}
    if len(missing) == len(to):
        raise smtplib.SMTPRecipientsRefused(missing)
    code, said = server.docmd("DATA")
    if code // 100 != 3:
        raise smtplib.SMTPDataError(code, said)
    before()
    server.sock.settimeout(patience)
    server.send(re.sub(rb"(?m)^\.", b"..", mail.as_bytes(policy=LINES)) + b".\r\n")  # a lone period ends the text
    code, said = server.getreply()
    server.sock.settimeout(TIMEOUT_SECONDS)
    if code // 100 in (4, 5):
        raise smtplib.SMTPDataError(code, said)
    if code // 100 != 2:  # no answer that means anything. The provider may have the mail
        raise smtplib.SMTPServerDisconnected(f"Unexpected answer: {code}")
    return missing


def deliver(site, router, folder, make, before=nothing, taken=nothing, patience=TAKEN_SECONDS):
    """make: the message, once the sender is known. before: called right before its text is sent. taken: called as soon
    as the provider has it, with the addresses that it refused. patience: seconds to wait for that."""
    user, password = login(site, folder)
    sender = site.alerts.sender or (user if ADDRESS.fullmatch(user) else site.alerts.to[0])
    mail = make(sender)
    with provider(site, router, (user, password)) as server:
        # some may be refused while others got it. Then it counts as sent, or they would get it again and again
        missing = transfer(server, mail, sender, site.alerts.to, before, patience)
        taken(missing)
        if missing:
            said = next(iter(missing.values()))
            print(f"alerts: refused for {len(missing)} of {len(site.alerts.to)} addresses: {said}", flush=True)
    return list(missing)


def message(site, router, sender, subject, lines, number):
    mail = EmailMessage()
    mail["Subject"] = subject if len(subject) <= SUBJECT_LENGTH else subject[: SUBJECT_LENGTH - 1] + "…"
    mail["From"] = Address(f"Routemox router {router.upper()}", addr_spec=sender)
    mail["To"] = ", ".join(site.alerts.to)
    mail["Date"] = format_datetime(localtime())
    mail["Message-ID"] = f"<{number}@{hostname(router)}.{site.domain}>"
    mail["Auto-Submitted"] = "auto-generated"  # so that nothing answers it by itself (RFC 3834, section 5)
    who = f"Sent by router {router.upper()}, {hostname(router)}.{site.domain}."
    text = "\n".join([*lines, "", "-- ", f"{who} You choose what is sent on its web page.", ""])
    mail.set_content(text, cte="quoted-printable")  # ASCII only, which every server takes (RFC 6152 is an extension)
    return mail


def when(ms):
    try:
        return time.strftime("%b %-d, %-I:%M:%S %p %Z", time.localtime(ms / 1000))
    except (TypeError, ValueError, OverflowError, OSError):
        return "At an unknown time:"


def about(site, router, events, number):
    """The mail about these events, as a function of the sender. An event in a damaged file must not stop the others."""
    words = [one_line(event_text.text({**e, "router": router})) for e in events]
    more = f" (and {len(events) - 1} more)" if len(events) > 1 else ""
    lines = [f"{when(e.get('at'))}  {said}" for e, said in list(zip(events, words, strict=True))[-LISTED:]]
    if len(events) > LISTED:
        lines.insert(0, f"The newest {LISTED} of {len(events)} events. The timeline on the web page has all of them.\n")
    return lambda sender: message(site, router, sender, words[0] + more, lines, number)


def test(site, router, folder):
    """A mail that someone asked for, to see whether it arrives. Returns the addresses that were refused, or raises
    Trouble. It takes no longer than the page waits: a slow provider is one that does not answer."""
    line = f"{when(time.time() * 1000)}  This is a test. Alerts from router {router.upper()} arrive here."
    number, found = f"test.{secrets.token_hex(8)}", []

    def work():
        try:
            make = lambda sender: message(site, router, sender, "Test", [line], number)  # noqa: E731
            found.append(deliver(site, router, folder, make, patience=TIMEOUT_SECONDS))
        except Trouble as trouble:
            found.append(trouble)
        except Exception as error:  # noqa: BLE001 - its text may hold a part of the password
            print(f"alerts: test: {type(error).__name__}", flush=True)
            found.append(Trouble("failed"))

    worker = threading.Thread(target=work, daemon=True)
    worker.start()
    worker.join(TEST_SECONDS)
    result = found[0] if found else Trouble("no-answer")
    if isinstance(result, Trouble):
        raise result
    return result


def proper(state):
    """What is usable of a file that may be damaged, or None."""
    if not isinstance(state, dict) or type(state.get("done")) is not int:
        return None
    sending, unsure, sent, own = (state.get(k) for k in ("sending", "unsure", "sent", "id"))
    sending = sending if type(sending) is int else None
    return {
        "done": state["done"],
        "sending": sending,
        "unsure": (unsure if type(unsure) is int and unsure > 0 else 1) if sending else 0,
        "sent": [t for t in sent if isinstance(t, int | float)] if isinstance(sent, list) else [],
        "lasting": state.get("lasting") if state.get("lasting") in LASTING else None,
        "id": own if isinstance(own, str) and own.isalnum() else secrets.token_hex(8),
    }


@dataclass
class Try:
    """What became of one mail. `begun`: its text was sent, so the provider may have it."""

    begun: bool = False
    taken: bool = False


class Alerts:
    """One look at a time. What `state` holds is on the disk too:

    done     up to where events were mailed
    sending  up to where the mail goes whose text was sent, but which the provider has not confirmed
    unsure   how many copies of that one were sent
    sent     when mails were sent, confirmed or not
    lasting  a problem that stays until the next mail
    id       a text that no other installation has
    """

    def __init__(self, router, site, folder, kept, deliver=deliver, clock=time.time):
        self.router, self.site, self.folder, self.kept, self.deliver = router, site, folder, kept, deliver
        self.clock = clock
        self.state = proper(read_json(kept / STATE, None))
        self.events, self.mark = [], None
        self.first = None  # (number of the first event that waits, since when it was seen)
        self.again = None  # (not before, while the login is this one)
        self.problem = None  # code
        self.silent_since = None
        self.said = None

    def step(self, now):
        if not self.site.alerts:
            (self.kept / STATE).unlink(missing_ok=True)  # so that nothing old is mailed once it is on again
            self.state = self.problem = None
            return
        self.look()
        newest = self.events[-1]["n"] if self.events else 0
        if not self.state:
            self.state = proper({"done": newest})
            self.save()
        waiting = [e for e in self.events if e["n"] > self.state["done"] and self.wanted(e)]
        if not waiting:
            if newest > self.state["done"]:  # so that these are not mailed if someone chooses them later
                self.keep(done=newest, sending=None, unsure=0)
            self.first, self.problem = None, self.state["lasting"]
            return
        if not self.first or self.first[0] != waiting[0]["n"]:
            self.first = (waiting[0]["n"], now)  # not the event's own time, which another clock may have given
        if 0 <= now - self.first[1] < COLLECT_SECONDS:
            return
        if self.again and 0 <= self.again[0] - now <= REFUSED_SECONDS and self.again[1] == self.login():
            return
        if len(self.sent(now)) >= MOST_PER_HOUR:
            return
        self.send(now, waiting)

    def sent(self, now):
        return [t for t in self.state["sent"] if 0 <= now - t < 3600]

    def send(self, now, waiting):
        last = self.state["sending"]
        if not last or not any(e["n"] <= last for e in waiting):
            last = waiting[-1]["n"]
        elif self.state["unsure"] >= MOST_UNSURE:
            self.give_up(last)
            return
        mail = [e for e in waiting if e["n"] <= last]
        number, this = f"{mail[0]['n']}-{last}.{self.state['id']}", Try()

        def before():  # on the disk first: a router that stops right now may have sent it
            this.begun = True
            self.keep(sending=last, unsure=self.state["unsure"] + 1, sent=[*self.sent(now), now])

        def taken(missing):  # at once: what comes after it may take long, or break off
            this.taken = True
            self.keep(done=last, sending=None, unsure=0, lasting="some-refused" if missing else None)

        try:
            make = about(self.site, self.router, mail, number)
            self.deliver(self.site, self.router, self.folder, make, before=before, taken=taken)
        except Exception as error:
            if this.taken:
                print(f"alerts: after sending: {type(error).__name__}", flush=True)
            elif isinstance(error, Trouble):
                self.failed(error, this, last)
                return
            else:
                self.again, self.problem = (self.clock() + REFUSED_SECONDS, self.login()), "failed"
                raise
        self.again = self.silent_since = self.said = self.first = None
        self.problem = self.state["lasting"]
        print(f"alerts: sent, {len(mail)} events", flush=True)

    def failed(self, trouble, this, last):
        now = self.clock()  # the try may have taken minutes
        self.again = (now + trouble.wait, self.login())
        self.say(f"alerts: {trouble.code} {trouble.said}".strip())
        if trouble.code != "no-answer":
            self.silent_since, self.problem = None, trouble.code
            if this.begun:  # so this copy did not arrive. An earlier one still may have, unless the refusal is final
                unsure = self.state["unsure"] - 1 if trouble.wait < REFUSED_SECONDS else 0
                self.keep(sending=last if unsure else None, unsure=unsure)
            return
        self.silent_since = self.silent_since or now
        if now - self.silent_since >= SILENT_SECONDS:
            self.problem = trouble.code
        if this.begun:
            self.again = (now + LATER_SECONDS, self.login())  # then the next copy, or no more, see `send`

    def give_up(self, last):
        self.keep(done=last, sending=None, unsure=0, lasting="unconfirmed")
        self.problem = "unconfirmed"
        self.silent_since = self.first = None

    def look(self):
        """Read the file again if there is something new in it."""
        file = self.kept / f"events/{self.router}.jsonl"
        try:
            status = file.stat()
            mark = (status.st_mtime_ns, status.st_size)
        except FileNotFoundError:
            mark = None
        if mark != self.mark:
            self.events, self.mark = read(file)[0], mark

    def wanted(self, event):
        group = ALSO.get(event["kind"], GROUP.get(event["kind"]))
        return group in self.site.alerts.events and event["kind"] in ONLY.get(group, (event["kind"],))

    def login(self):
        try:
            return (self.folder / EMAIL_LOGIN).stat().st_mtime_ns
        except FileNotFoundError:
            return None

    def keep(self, **what):
        self.state |= what
        self.save()

    def save(self):
        """With a full disk it counts from memory."""
        try:
            write(self.kept / STATE, json.dumps(self.state).encode())
        except OSError as error:
            self.say(f"alerts: {error}")

    def say(self, words):
        if words != self.said:
            print(words, flush=True)
        self.said = words


class Sender(threading.Thread):
    """Runs the alerts beside the watch service."""

    def __init__(self, alerts):
        super().__init__(daemon=True)
        self.alerts = alerts

    @property
    def problem(self):
        return self.alerts.problem

    def run(self):
        while True:
            try:
                self.alerts.step(time.time())
            except Exception as error:  # noqa: BLE001 - nothing here may stop the thread
                self.alerts.say(f"alerts: {type(error).__name__}")  # its text may hold a part of the password
            time.sleep(LOOK_SECONDS)
