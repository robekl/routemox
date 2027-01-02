"""Reading what a program without rights wrote, for programs that have them.

Such a program talks to other machines, and somebody may have taken it over. So its file is not trusted: it may be a
pipe on which the reader would wait for ever, a link to something else, far too long, or hold anything at all.

This file imports nothing of the rest, like faults.py."""

import json
import os
import stat

LONGEST = 16_384  # bytes


def read(path, longest=LONGEST):
    """The object in this JSON file, or {} if it is anything but that."""
    try:
        file = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return {}
    try:
        if not stat.S_ISREG(os.fstat(file).st_mode):
            return {}
        data = os.read(file, longest + 1)
        found = json.loads(data) if len(data) <= longest else {}
    except (OSError, ValueError, RecursionError):
        return {}
    finally:
        os.close(file)
    return found if isinstance(found, dict) else {}


def number(value):
    return value if type(value) in (int, float) and 0 <= value < 1e12 else None


def line(value, longest):
    """One line of text without anything that cannot be seen"""
    return "".join(c if c.isprintable() else " " for c in value[:longest]) if isinstance(value, str) else ""
