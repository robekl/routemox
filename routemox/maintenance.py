"""Which of the two routers is in maintenance, or none: someone works on it or on its Proxmox host.

One fact for the pair, so it can never be both. Each router keeps it on its disk and sends it along every second, and
the newest one counts. So it also survives while one of them is off. What it changes is in the places that ask for it:
handover.py, live.py and the installer's update.py.

  n        its number: the time in milliseconds, or one more than the last number if that is higher. So a change is
           always newer than what this router knew, and if both were changed while apart, the later change counts
  at       when, in milliseconds, by the clock of the router where it was changed
  router   the one in maintenance, or None; then `ended` is the one that was
  by, on   who changed it, and on which router
  here     only in the file of that router, which writes it into the timeline
"""

import fcntl
import json
import time
from pathlib import Path

from routemox.machine import read_json, write

KEPT = Path("/var/lib/routemox")
RUN = Path("/run/routemox")  # in memory
NAME = "maintenance.json"
NOTHING = {"n": 0, "at": 0, "router": None, "ended": None, "by": "", "on": None}


class Changed(Exception):  # noqa: N818 - no error, but an answer
    """Someone else was faster: this is not about the router that is in maintenance now."""


def read(kept=None, running=None):
    """With a full disk, what the other router said is only in memory."""
    return newest(*(read_json(folder / NAME, None) for folder in (kept or KEPT, running or RUN)))


def proper(fact):
    return (
        isinstance(fact, dict)
        and all(type(fact.get(k)) is int and fact[k] >= 0 for k in ("n", "at"))
        and [fact.get("router"), fact.get("ended")] in (["a", None], ["b", None], [None, "a"], [None, "b"])
        and fact.get("on") in ("a", "b")
        and isinstance(fact.get("by"), str)
    )


def newest(*facts):
    """The one that counts, or NOTHING. Of two that are the same, the first."""
    return max(filter(proper, facts), key=lambda f: (f["n"], f["on"]), default=NOTHING)


def change(router, by, on, kept=None, clock=time.time, ending=None, running=None):
    """router: the one that goes into maintenance, or None to end it. ending: then only if it is this one. Returns
    whether that is new. Raises Changed if another router is in maintenance."""
    with Lock(kept or KEPT):
        now = read(kept, running)
        if now["router"] == router:
            return False
        if now["router"] and (router or ending not in (None, now["router"])):
            raise Changed
        at = round(clock() * 1000)
        fact = {"n": max(at, now["n"] + 1), "at": at, "router": router, "ended": now["router"], "by": by, "on": on}
        keep({**fact, "here": True}, kept)
        return True


def hear(fact, kept=None, running=None):
    """What the other router says. Raises OSError if it cannot be saved. Then it counts from memory, until it can."""
    saved = (kept or KEPT) / NAME

    def news(known):
        return newest(known, fact) is fact

    if not news(read_json(saved, None)):
        return
    try:
        with Lock(kept or KEPT):
            if news(read_json(saved, None)):  # it may have been changed here just now
                keep({k: fact[k] for k in NOTHING}, kept)
    except OSError:
        if news(read(kept, running)):
            write((running or RUN) / NAME, json.dumps({k: fact[k] for k in NOTHING}).encode())
        raise


def keep(fact, kept):
    write((kept or KEPT) / NAME, json.dumps(fact).encode())


class Lock:
    """The watch service and whoever changes it are different programs."""

    def __init__(self, kept):
        kept.mkdir(parents=True, exist_ok=True)
        self.file = (kept / "maintenance.lock").open("w")

    def __enter__(self):
        fcntl.flock(self.file, fcntl.LOCK_EX)

    def __exit__(self, *_):
        self.file.close()
