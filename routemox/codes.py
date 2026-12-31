"""The 6-digit codes of an authenticator app (TOTP, RFC 6238), and recovery codes for when the app is lost.

SHA-1, 6 digits and 30 seconds are what every app understands: some ignore anything else in the link that they scan.
"""

import base64
import contextlib
import fcntl
import hashlib
import hmac
import json
import secrets
import struct
from urllib.parse import quote, urlencode

from routemox.machine import read_json, write_private

FILE = "codes.json"
STEP_SECONDS = 30
DIGITS = 6
SECRET_BYTES = 20  # RFC 4226, section 4 recommends 160 bits
AROUND = (
    1  # steps before and after now that count too: clocks differ, and typing takes a moment (RFC 6238, section 5.2)
)
RECOVERY_CODES = 10
LETTERS = "abcdefghjkmnpqrstuvwxyz23456789"  # none that look alike
RECOVERY_LETTERS = 24  # 118 bits. From 112 on, a plain hash is enough (NIST SP 800-63B-4, section 3.1.2.2)


def new_secret():
    """As text, the way apps take it when it is typed"""
    return base64.b32encode(secrets.token_bytes(SECRET_BYTES)).decode()


def is_secret(text):
    try:
        return isinstance(text, str) and len(base64.b32decode(text)) == SECRET_BYTES
    except ValueError:
        return False


def code(secret, step):
    """RFC 4226, section 5.3"""
    digest = hmac.new(base64.b32decode(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    start = digest[-1] & 15
    number = struct.unpack(">I", digest[start : start + 4])[0] & 0x7FFFFFFF
    return f"{number % 10**DIGITS:0{DIGITS}}"


def step_of(secret, given, now, used=()):
    """The step whose code this is, or None. used: steps whose codes were used, because none may count twice (RFC 6238,
    section 5.2)."""
    given = "".join(given.split()) if isinstance(given, str) else ""
    if len(given) != DIGITS or not given.isascii() or not given.isdigit():
        return None
    middle, found = int(now) // STEP_SECONDS, None
    for step in range(max(0, middle - AROUND), middle + AROUND + 1):
        if hmac.compare_digest(code(secret, step), given) and step not in used:
            found = step
    return found


def link(secret, account, site):
    """What an app reads from the QR code. site: which installation it is, for people who have several"""
    label = quote(f"Routemox {site}:{account}", safe="")
    return f"otpauth://totp/{label}?" + urlencode({"secret": secret, "issuer": f"Routemox {site}"}, quote_via=quote)


def new_recovery_codes():
    """[text]. Each counts once."""
    raw = ["".join(secrets.choice(LETTERS) for _ in range(RECOVERY_LETTERS)) for _ in range(RECOVERY_CODES)]
    return ["-".join(r[i : i + 4] for i in range(0, RECOVERY_LETTERS, 4)) for r in raw]


def recovery_hash(given):
    """What is saved of one. They are random and long, so a slow hash as for passwords would add nothing."""
    plain = "".join(c for c in given.lower() if c in LETTERS) if isinstance(given, str) else ""
    return hashlib.sha256(plain.encode()).hexdigest() if len(plain) == RECOVERY_LETTERS else None


def picture(text):
    """The QR code as rows of "0" and "1", for the page to draw"""
    import segno  # only when somebody sets this up: it takes memory

    return ["".join(str(int(dot)) for dot in row) for row in segno.make(text, error="m", micro=False).matrix]


def counted(running):
    """{name: {"wrong", "at", "since", "key", "used"}} of the accounts with something to remember. What does not fit is
    left out: a damaged file must not keep anybody from signing in."""
    found = read_json(running / FILE, {})
    kinds = {"wrong": int, "at": (int, float), "since": (int, float), "key": str, "used": list}
    return {
        name: known
        for name, known in (found.items() if isinstance(found, dict) else ())
        if isinstance(known, dict)
        and all(isinstance(known.get(part), kind) for part, kind in kinds.items())
        and all(type(step) is int for step in known["used"])
    }


class Guard:
    """Which codes were used, and how many wrong ones came in a row for each account. In memory, for this router: it
    matters for a moment only, and it works with a full disk. Whoever gets here knows the password, so somebody who does
    not cannot lock anyone out."""

    FREE, SECONDS, LONGEST_WAIT = 5, 60, 3600
    # In a row, and then only an admin or the command line helps. NIST SP 800-63B-4, section 3.2.2 allows 100 for an
    # account, and each of the two routers counts by itself.
    MOST = 50

    def __init__(self, running, clock):
        self.running, self.clock = running, clock

    @contextlib.contextmanager
    def alone(self):
        """One at a time: the page and the command line are different programs, and a program has several threads."""
        self.running.mkdir(parents=True, exist_ok=True)
        with (self.running / f"{FILE}.lock").open("w") as file:
            fcntl.flock(file, fcntl.LOCK_EX)
            yield

    def about(self, name, secret):
        """What counts with this secret. With a new one, everything starts anew: also on a router that did not hear of
        it, or an old row of wrong codes there would lock somebody out after a failover."""
        key, known = hashlib.sha256(secret.encode()).hexdigest()[:16], counted(self.running).get(name)
        fresh = {"wrong": 0, "at": 0, "since": 0, "key": key, "used": []}
        return known if known and known["key"] == key else fresh

    def save(self, name, known):
        everyone = {**counted(self.running), name: known}
        write_private(self.running / FILE, json.dumps(everyone).encode())

    def wait(self, known):
        """Seconds until the next try, or None for never"""
        if known["wrong"] >= self.MOST:
            return None
        if known["wrong"] < self.FREE:
            return 0
        wait = min(self.SECONDS * 2 ** (known["wrong"] - self.FREE), self.LONGEST_WAIT)
        passed = self.clock() - known["at"]
        return max(1, round(wait - passed)) if 0 <= passed < wait else 0

    def check(self, name, secret, given, recovery=()):
        """What this is: ("right", None), ("wrong", None), ("recovery", its hash) if that is one of these hashes, or no
        answer yet: ("wait", seconds), ("over", None). All in one, or several tries at once would get through one wait.
        A code is remembered as used. A recovery code is not: who takes it out of the account then calls `forget`."""
        now = self.clock()
        with self.alone():
            known = self.about(name, secret)
            wait = self.wait(known)
            if wait != 0:
                return ("over", None) if wait is None else ("wait", wait)
            # The whole window is remembered and not only the last step: after one sign-in with a clock that is ahead,
            # no code would count until that time
            used = [s for s in known["used"] if abs(s - int(now) // STEP_SECONDS) <= 2 * AROUND]
            step = step_of(secret, given, now, used)
            if step is not None:
                self.save(name, {**known, "used": [*used, step], "wrong": 0})
                return "right", None
            one = recovery_hash(given)
            if one is not None and one in recovery:
                return "recovery", one
            wrong = known["wrong"] + 1
            since = known["since"] if wrong > 1 else now
            self.save(name, {**known, "used": used, "wrong": wrong, "at": now, "since": since})
            return "wrong", None

    def forget(self, name):
        """The row of wrong codes ends: an admin or the command line has helped, or a recovery code was right."""
        with self.alone():
            if known := counted(self.running).get(name):
                self.save(name, {**known, "wrong": 0})
