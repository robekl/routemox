"""Release numbers, such as 13.1: the Debian release Routemox is based on, a dot, and a number that goes up by one.

The second part starts at 1 again with each Debian release. Both are whole numbers without leading zeros, so 13.10 comes
after 13.9, and 14.1 after both. Compare `parts`, never the text.
"""

import re
from pathlib import Path

VERSION = Path(__file__).resolve().parents[1] / "VERSION"
FORM = re.compile(r"([1-9][0-9]?)\.([1-9][0-9]{0,3})")


def parts(text):
    """(13, 1) for "13.1"."""
    match = FORM.fullmatch(text)
    if not match:
        raise ValueError(f"not a release number: {text!r}")
    return int(match[1]), int(match[2])


def known():
    """The number of the program that runs, or None if its file is damaged. For places that only show it."""
    try:
        return current()
    except (OSError, ValueError):
        return None


def current(file=None):
    text = (file or VERSION).read_text().strip()
    parts(text)
    return text
