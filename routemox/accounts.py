"""Who may use the web page: admins, and viewers who can only look.

Both routers have the same accounts and the same secret for signing, so a failover does not sign anyone out.
"""

import base64
import contextlib
import fcntl
import hashlib
import hmac
import json
import re
import secrets
import threading
import time

from routemox.machine import read_json, write_private

FILE, KEY = "secrets/accounts.json", "secrets/session-key"
ADMIN, VIEWER = "admin", "viewer"
NAME = re.compile(r"[a-z][a-z0-9._-]{0,31}")
LONGEST = 1000  # characters in a password: its hash is computed at every sign-in
SESSION_SECONDS = 12 * 3600  # since its last use
LONGEST_SECONDS = 7 * 86400  # since the sign-in, however much it is used
RENEW_SECONDS = 1800
# scrypt with N=2^15, r=8, p=3 is one of the settings OWASP recommends (Password Storage Cheat Sheet). Uses 32 MB.
SCRYPT = {"n": 2**15, "r": 8, "p": 3, "maxmem": 64 * 2**20}
TOGETHER = threading.BoundedSemaphore(2)  # this many at a time, so that guessing cannot fill the memory
ROOM = threading.BoundedSemaphore(6)  # and this many with those that wait, so that the page has threads left for others
LETTERS = "abcdefghjkmnpqrstuvwxyz23456789"  # none that look alike


def one_time_password():
    return "-".join("".join(secrets.choice(LETTERS) for _ in range(5)) for _ in range(4))


class Crowded(Exception):
    """So many passwords are being checked that another one would only wait."""


def digest(password, salt):
    if not ROOM.acquire(blocking=False):
        raise Crowded
    try:
        with TOGETHER:
            return hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), **SCRYPT).hex()
    finally:
        ROOM.release()


def hashed(password):
    salt = secrets.token_hex(16)
    return {"salt": salt, "hash": digest(password, salt)}


def last_admin(everyone, name):
    return [n for n, a in everyone.items() if a["role"] == ADMIN] == [name]


NOTES, MOST_NOTES = "account-notes.json", 100


@contextlib.contextmanager
def alone(running, name):
    """Only one program at a time changes this file."""
    running.mkdir(parents=True, exist_ok=True)
    with (running / f"{name}.lock").open("w") as file:
        fcntl.flock(file, fcntl.LOCK_EX)
        yield running / name


def note(running, now, kind, **about):
    """For the timeline: somebody changed an account, or tried many passwords. The page and the command line are
    different programs, so it goes through a file. It is in memory: a full disk must not keep anybody from changing a
    password."""
    with contextlib.suppress(OSError), alone(running, NOTES) as file:
        known = notes(running)
        at = max(now, known[-1]["at"] + 0.001 if known else 0)  # each has a time of its own, so none is passed over
        known.append({"at": at, "kind": kind, **about})
        # sign-ins have a limit of their own, so that neither pushes the other out before the timeline has read it
        same = [n for n in known if (n["kind"] == "signed-in") == (kind == "signed-in")]
        gone = {n["at"] for n in same[:-MOST_NOTES]}
        write_private(file, json.dumps([n for n in known if n["at"] not in gone]).encode())


def notes(running):
    found = read_json(running / NOTES, [])
    whole = isinstance(found, list) and all(
        isinstance(n, dict) and isinstance(n.get("at"), int | float) and isinstance(n.get("kind"), str) for n in found
    )
    return found if whole else []  # a damaged file


class Accounts:
    def __init__(self, folder, clock=time.time):
        self.folder, self.clock = folder, clock

    def all(self):
        return read_json(self.folder / FILE, {})

    def edit(self, change):
        """For Changes.share: read the accounts, let `change` change them, and return the file's new content."""

        def make():
            everyone = self.all()
            change(everyone)
            return json.dumps(everyone).encode()

        return make

    def right(self, name, password):
        """The account, if this is its password. Else None."""
        account = self.all().get(name)
        # as much work for a name that does not exist, so the time taken does not tell
        found = digest(password, account["salt"] if account else "00" * 16)
        return account if account and hmac.compare_digest(found, account["hash"]) else None

    # ---- sessions: nothing is stored, the token proves itself

    def sign(self, text, account):
        key = (self.folder / KEY).read_bytes()
        # with these in it, a new password or signing out ends every session of the account
        state = f"{account['hash']}.{account.get('signed_out', 0)}"
        if second := account.get("second"):
            # turning it on ends every session too. A router with a version that does not know it signs without this, so
            # a sign-in there, which asks for no code, is worth nothing here
            state += f".{hashlib.sha256(second['secret'].encode()).hexdigest()}"
        return hmac.new(key, f"{text}.{state}".encode(), hashlib.sha256).hexdigest()

    def token(self, name, account, began=None):
        """began: the sign-in, for a token that takes the place of an older one."""
        now = int(self.clock())
        text = base64.urlsafe_b64encode(json.dumps([name, now, began or now]).encode()).decode()
        return f"{text}.{self.sign(text, account)}"

    def who(self, token):
        """(name, account, the time of the sign-in if the token should be renewed or else None), or None."""
        try:
            text, signature = token.split(".")
            name, since, began = json.loads(base64.urlsafe_b64decode(text))
            account = self.all()[name]
            if not hmac.compare_digest(signature, self.sign(text, account)):
                return None
        except (AttributeError, ValueError, KeyError, TypeError, OSError):
            return None
        age = self.clock() - since
        if not -60 <= age < SESSION_SECONDS or self.clock() - began >= LONGEST_SECONDS:
            return None
        return name, account, began if age > RENEW_SECONDS else None


class Tries:
    """After several wrong passwords for one name from one device, that device waits a minute before the next try. Other
    devices do not, or anyone could lock the admin out."""

    LIMIT, SECONDS, MOST = 5, 60, 1000

    def __init__(self, clock=time.time):
        self.clock, self.wrong, self.lock = clock, {}, threading.Lock()

    def recent(self, who):
        return [t for t in self.wrong.get(who, []) if 0 <= self.clock() - t < self.SECONDS]

    def blocked(self, who):
        with self.lock:
            return len(self.recent(who)) >= self.LIMIT

    def failed(self, who):
        with self.lock:
            self.wrong[who] = [*self.recent(who), self.clock()]
            if len(self.wrong) > self.MOST:
                self.wrong = {w: self.wrong[w] for w in self.wrong if self.recent(w)}
            while len(self.wrong) > self.MOST:
                del self.wrong[next(iter(self.wrong))]


class Guesses:
    """How many wrong passwords came in a row for each account, from all devices together. Nobody is refused for that,
    or anyone could lock the admin out. It is in a file, because the program ends when nobody uses the page."""

    FILE, FIRST, QUIET_SECONDS = "wrong-passwords.json", 20, 3600

    def __init__(self, running, clock=time.time):
        self.running, self.clock = running, clock

    def rows(self):
        found = read_json(self.running / self.FILE, {})
        return found if isinstance(found, dict) else {}  # a damaged file

    def change(self, name, change):
        with contextlib.suppress(OSError), alone(self.running, self.FILE) as file:
            rows = self.rows()
            row = {"count": 0, "last": 0, "told": 0, "at": 0}
            known = rows.get(name)
            if isinstance(known, dict) and known.keys() == row.keys():
                row = known if all(isinstance(v, int | float) for v in known.values()) else row
            answer = change(row, self.clock())
            write_private(file, json.dumps({**rows, name: row}).encode())
            return answer
        return None

    def wrong(self, name):
        """The number so far if it is worth telling, or else None. That is so for the 20th, and then each time it has
        become ten times as many. A new row waits until an hour after the last telling: who knows a password could end
        the row again and again, and so push everything else out of the timeline."""

        def change(row, now):
            if not 0 <= now - row["last"] < self.QUIET_SECONDS:
                row.update(count=0, told=0)
            row.update(count=row["count"] + 1, last=now)
            if row["count"] < max(self.FIRST, row["told"] * 10):
                return None
            if not row["told"] and 0 <= now - row["at"] < self.QUIET_SECONDS:
                return None
            row.update(told=row["count"], at=now)
            return row["count"]

        return self.change(name, change)

    def right(self, name):
        if name in self.rows():
            self.change(name, lambda row, _: row.update(count=0, told=0))
