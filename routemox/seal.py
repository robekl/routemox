"""The seal on what the two routers tell each other every second.

The packets go over the sync link, and whoever can send there could pose as one of the two. So each packet says when it
was sent and carries a seal, made with the key that only the two routers have (HMAC, RFC 2104).

A router with an older version makes no seal, and both must understand each other while only one of them is updated. So
packets without one count, but not while the other router is there and seals its own: then they are not from it.

Two clocks are used. How long ago something was heard is measured with one that nobody can set (time.monotonic). When a
packet was sent is counted from the time at which this program started, so setting the clock later changes nothing.
"""

import hashlib
import hmac
import json
import time
from pathlib import Path

from routemox.link import KEY
from routemox.machine import read_json

# Without a sealed packet for so long, one without a seal counts again: the other router may have an older version now.
QUIET_SECONDS = 10


def seal(key, message):
    text = json.dumps(message, sort_keys=True, separators=(",", ":"))
    return hmac.new(key, b"routemox report\n" + text.encode(), hashlib.sha256).hexdigest()


class Seal:
    def __init__(self, key=Path("/") / KEY):
        self.file, self.key = key, None
        self.heard = None  # when the last sealed one came
        self.sent = None  # when the other router sent it, as it says
        self.began = time.time() - time.monotonic()

    def go_on(self, last, now):
        """After a restart of this service. last: the file with the newest report of the other router. Without this, a
        packet without a seal would count again after each change of the settings."""
        try:
            age = time.time() - last.stat().st_mtime
        except OSError:
            return
        sent = read_json(last, {}).get("sent")
        if self.read() and type(sent) in (int, float) and 0 <= age <= QUIET_SECONDS:
            self.heard, self.sent = now - age, sent

    def read(self):
        """It stays the same while this service runs: making a router again gives both a new one and restarts them."""
        if self.key is None:
            try:
                self.key = self.file.read_bytes()
            except OSError:
                return None
        return self.key

    def pack(self, message, now):
        """With the time in it, somebody else cannot send an old packet again."""
        message = {**message, "sent": self.began + now}
        key = self.read()
        return json.dumps({**message, "seal": seal(key, message)} if key else message).encode()

    def open(self, data, now):
        """The message, or None if it does not count. Whatever somebody sends, this must not fail."""
        try:
            return self.opened(json.loads(data), now)
        except (ValueError, RecursionError):  # no JSON, nested too deeply, or text that no encoding has
            return None

    def opened(self, message, now):
        if not isinstance(message, dict):
            return None
        quiet = self.heard is None or not 0 <= now - self.heard <= QUIET_SECONDS
        given, key = message.pop("seal", None), self.read()
        if given is None or key is None:
            message.pop("sent", None)  # nobody vouches for it
            return message if quiet else None
        if not isinstance(given, str) or not hmac.compare_digest(given.encode(), seal(key, message).encode()):
            return None
        sent = message.get("sent")
        if type(sent) not in (int, float) or not (quiet or sent > self.sent):
            return None  # an old one, sent again. After a silence, the other clock may have been put right meanwhile
        self.heard, self.sent = now, sent
        return message
