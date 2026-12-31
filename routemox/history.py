"""The history of settings: one numbered, labeled entry for each change, with the whole settings file after it.

The settings file is what counts. Entries are never replayed: going back means using an entry's settings as a new
change. An entry's file name holds a hash of its content, so the two routers can simply add what the other one lacks.
A later version of Routemox may give entries more facts, or make new kinds of them. This version must keep those as they
are: the other router may have the later version during an update, and the entries stay after going back from it.
Passwords, keys and certificates are never in here.
"""

import datetime
import hashlib
import json
import re
from dataclasses import asdict, dataclass, field, fields

from routemox import settings
from routemox.machine import read_json, write_private

KEEP = 100
KINDS = ("installed", "change", "undo", "back", "restore", "setup")
KIND = re.compile(r"[a-z][a-z0-9-]{0,29}")
LABEL_LENGTH = 100
ID = re.compile(r"\d{6}-[0-9a-f]{12}")
AT = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z")


def now():
    return datetime.datetime.now(datetime.UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


@dataclass(frozen=True)
class Entry:
    number: int
    at: str  # UTC, always to the millisecond, so text order is time order
    by: str
    kind: str
    settings: str  # the whole file
    label: str = ""
    of: int | None = None  # the number of the change that was undone, or gone back to
    parent: str | None = None  # the id of the entry it changed. Usually the one before it; not if changed apart
    more: dict = field(default_factory=dict, hash=False)  # facts from a later version, which this one does not know

    @classmethod
    def read(cls, facts):
        known = {f.name for f in fields(cls)} - {"more"}
        return cls(
            **{k: v for k, v in facts.items() if k in known}, more={k: v for k, v in facts.items() if k not in known}
        )

    @property
    def facts(self):
        """As it is stored and sent"""
        known = asdict(self)
        more = known.pop("more")
        return known | more

    @property
    def shown_as(self):
        """Its kind, or that of any change if a later version made this kind"""
        return self.kind if self.kind in KINDS else "change"

    @property
    def id(self):
        """The same in every version, or a pair would never agree during an update. A later version may add facts, and
        leaves one out where it has nothing to say. (`parent` is left out only here.)"""
        content = json.dumps({k: v for k, v in self.facts.items() if k != "parent" or v}, sort_keys=True).encode()
        return f"{self.number:06}-{hashlib.sha256(content).hexdigest()[:12]}"

    @property
    def order(self):
        return self.number, self.at, self.id


def tidy(label):
    """One line of text."""
    return " ".join("".join(c if c.isprintable() else " " for c in label).split())[:LABEL_LENGTH]


class History:
    def __init__(self, folder):
        self.folder = folder

    def ids(self):
        """Oldest first."""
        return sorted(p.stem for p in self.folder.glob("*.json") if ID.fullmatch(p.stem))

    def get(self, id):
        """None if there is none, or if it is damaged"""
        raw = read_json(self.folder / f"{id}.json", None) if ID.fullmatch(id) else None
        try:
            return _checked(raw)
        except (TypeError, ValueError, AttributeError):
            return None

    def entries(self):
        """Oldest first. Two routers that were changed apart may each have an entry with the same number."""
        return sorted(filter(None, map(self.get, self.ids())), key=lambda e: e.order)

    def newest(self):
        ids = self.ids()
        while ids:
            number = ids[-1][:6]
            last = [e for i in ids if i[:6] == number and (e := self.get(i))]  # two, if the routers were changed apart
            if last:
                return max(last, key=lambda e: e.order)
            ids = [i for i in ids if i[:6] != number]  # damaged; the ones before it are still good
        return None

    def lines(self):
        """(lost, counts). lost: the last entry of each line of changes that no longer counts: both routers were changed
        while they could not reach each other, and the newest entry of all is another one. A line that began before the
        oldest entry that is left is left out, because nobody can say where it belongs. counts: the line that counts"""
        entries = self.entries()
        known, before = {e.id: e for e in entries}, dict(zip(entries[1:], entries, strict=False))

        def parent(entry):  # an entry without one follows the one before it, as in `before` below
            return known.get(entry.parent) if entry.parent else before.get(entry)

        def line(entry):
            found = []
            while entry and entry not in found:
                found.append(entry)
                entry = parent(entry)
            return found

        newest = self.newest()
        counts = set(line(newest)) if newest else set()
        others = [e for e in entries if e not in counts and counts & set(line(e))]
        continued = {parent(e) for e in others}
        return [e for e in others if e not in continued], [e for e in entries if e in counts]

    def complete(self):
        """Can the entry with the highest number be read?"""
        ids = self.ids()
        return not ids or self.get(ids[-1]) is not None

    def next(self, text, by, kind, label="", of=None):
        """An entry for new settings. Not saved yet: that happens once the change is confirmed."""
        newest = self.newest()
        at = now()
        if newest:
            at = max(at, newest.at)  # a clock that went back must not put this change before the last one
        parent = newest.id if newest else None
        used = max((int(i[:6]) for i in self.ids()), default=0)  # also by one that cannot be read
        return Entry(used + 1, at, by, kind, text, tidy(label), of, parent)

    def add(self, *entries):
        self.folder.mkdir(parents=True, exist_ok=True)
        for entry in entries:
            write_private(self.folder / f"{entry.id}.json", json.dumps(entry.facts).encode())
        for old in self.entries()[:-KEEP]:
            (self.folder / f"{old.id}.json").unlink(missing_ok=True)

    def receive(self, raws):
        """Add entries the other router sent: all of them, or none if one is damaged. The one that then counts must have
        settings that this version understands. An older one may come from a newer version that was in use for a while,
        and is kept as it is: without it, the two histories would never be equal."""
        new = sorted(map(_checked, raws), key=lambda e: e.order, reverse=True)
        mine = self.newest()
        if new and (not mine or new[0].order > mine.order):
            settings.load(new[0].settings)
        self.add(*new)  # the newest first: if the power fails now, an older one must not count

    def before(self, which):
        """(the entry, the one it changed). which: a number, or an id. A number that both routers used, because they
        were changed apart, means the newest one."""
        entries = self.entries()
        places = [i for i, e in enumerate(entries) if which in (e.number, e.id)]
        if not places:
            return None, None
        entry = entries[places[-1]]
        if entry.parent:
            return entry, self.get(entry.parent)
        return entry, entries[places[-1] - 1] if places[-1] else None


def _checked(raw):
    """An entry as the other router sent it. Its settings are not checked."""
    entry = Entry.read(raw)
    text = (entry.at, entry.by, entry.kind, entry.settings, entry.label, entry.parent or "")
    if not all(isinstance(t, str) for t in text) or not AT.fullmatch(entry.at) or not isinstance(entry.of, int | None):
        raise ValueError(entry.number)
    if not KIND.fullmatch(entry.kind) or type(entry.number) is not int or not 1 <= entry.number <= 999999:
        raise ValueError(entry.kind)
    return entry


# ---- comparing settings


class _Missing:
    def __repr__(self):
        return "MISSING"


MISSING = _Missing()
NAMED_SECTIONS = tuple((name,) for name in settings.NAMED)


def parts(value):
    """What a value is made of, by name, or None if it can only be compared as a whole. A list of named sections, such
    as reservations, is compared by name, so adding one does not look like a change to all that follow."""
    if isinstance(value, dict):
        return value
    if isinstance(value, list) and value and all(isinstance(v, dict) and isinstance(v.get("name"), str) for v in value):
        named = {v["name"]: v for v in value}
        return named if len(named) == len(value) else None
    return None


def differences(before, after, where=()):
    """[(where, before, after)], with `where` as a tuple of names. A whole section that came or went is one line."""
    if before == after:
        return []
    old, new = parts(before), parts(after)
    if isinstance(before, list) and isinstance(after, list):
        # an empty list, and one that has gone, look alike
        old, new = ({} if not v else p for v, p in ((before, old), (after, new)))
    if old is None or new is None:
        return [(where, before, after)]
    return [
        line
        for name in dict.fromkeys([*old, *new])
        for line in differences(old.get(name, MISSING), new.get(name, MISSING), (*where, name))
    ]


class Conflict(Exception):
    def __init__(self, places):
        self.places = places
        super().__init__(", ".join(".".join(p) for p in places))


def take_back(current, after, before):
    """Undo one change that is not the newest: put back what it changed, and keep everything changed since.

    current: the settings now. after, before: as they were just after and just before that change. Raises Conflict where
    something it changed has been changed again since."""
    places = []
    result = _take_back(current, after, before, (), places)
    if places:
        raise Conflict(places)
    return result


def _take_back(current, after, before, where, places, item=False):
    """item: this is a network, connection, reservation or rule. If it is not there, it was removed or never made."""
    if after == before or current == before:
        return current
    if current == after:
        return before
    three = [parts(v) for v in (current, after, before)]
    a_list = any(isinstance(v, list) for v in (current, after, before))
    if a_list:
        # a list that is empty or not there has no parts yet; it is not something else
        three = [{} if v is MISSING or v == [] else p for v, p in zip((current, after, before), three, strict=True)]
    elif not item:
        # a section that is not in the file has only defaults; what else is in it can still be compared
        three = [{} if v is MISSING else p for v, p in zip((current, after, before), three, strict=True)]
    if any(p is None for p in three):
        places.append(where)
        return current
    now_, after_, before_ = three
    result = {}
    for name in _in_order(now_, before_):
        values = (p.get(name, MISSING) for p in three)
        value = _take_back(*values, (*where, name), places, a_list or where in NAMED_SECTIONS)
        if value is not MISSING:
            result[name] = value
    return list(result.values()) if a_list else result


def _in_order(current, before):
    """Every name in both. One that comes back goes behind the same neighbor as before: the first network is special."""
    order = list(current)
    last = -1
    for name in before:
        if name in order:
            last = order.index(name)
        else:
            last += 1
            order.insert(last, name)
    return order
