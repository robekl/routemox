"""Networks of known attackers: getting the lists, checking them, and giving them to the firewall.

Only the active router has the internet, so it fetches the lists, and the other one copies them over the link. Whatever
goes wrong, the last good lists stay in use. They belong to others, so Routemox holds no copy.

The firewall never depends on them: it declares empty sets, and a command of its own fills these afterward.
"""

import contextlib
import datetime
import fcntl
import hashlib
import ipaddress
import itertools
import json
import time
from dataclasses import dataclass
from pathlib import Path

from routemox import download
from routemox.download import Useless
from routemox.generate.firewall import ATTACKERS, IMPOSSIBLE, MOST_REACHED, PRIVATE, REACHED, REMEMBER, SUSPECTS
from routemox.link import Unreachable
from routemox.machine import read_json, run, write
from routemox.settings import WIDEST

STATE = "var/lib/routemox/attackers.json"  # what is known about each list
NETWORKS = "var/lib/routemox/attackers-networks.json"  # a file of its own: the watch service reads the other one often
ELEMENTS = "var/lib/routemox/attackers.nft"  # nftables.service loads it at the start, see generate/firewall.py
# The last try for each list. In memory, so a full disk does not matter, and on the disk, for a restart
TRIED, TRIED_KEPT = "run/routemox/attackers-tried.json", "var/lib/routemox/attackers-tried.json"
LOCK = "run/routemox/attackers-lock"
DAY = 86400  # Spamhaus: "should not be downloaded from our website more than once per day"
RETRY_SECONDS = 3600  # after a failure. Spamhaus and DShield: not more than once per hour
COPY = "copy"  # stands in TRIED for a copy from the other router
COPY_SECONDS = 60  # between two tries for that
LARGEST = 3_000_000  # bytes. The longest one had 213,000 in December 2026
SHRINK = 0.5  # a list with fewer entries than this part of the last one is probably damaged
BELIEVE_SECONDS = 14 * DAY  # after so long, a much shorter list is probably meant
SHARE = 1 / 50  # of all addresses: the most that one list may name. DROP had 0.35 percent of IPv4 in December 2026
EVERYBODY = {4: ipaddress.ip_network("0.0.0.0/0"), 6: ipaddress.ip_network("2000::/3")}  # who may be on the internet
NOBODY = [ipaddress.ip_network(n) for n in (*IMPOSSIBLE, *PRIVATE, "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
LOCK_TRIES = 6  # a change of settings may be going on, which takes several seconds


def spamhaus(text):
    """One JSON object in each line. The last one is about the file."""
    found, about = [], {}
    for line in text.splitlines():
        try:
            entry = json.loads(line)
        except ValueError as error:
            raise Useless("not-readable") from error
        if isinstance(entry, dict) and "cidr" in entry:
            found.append(entry["cidr"])
        elif isinstance(entry, dict) and entry.get("type") == "metadata":
            about = entry
    if about.get("records") != len(found):
        raise Useless("cut-off")
    # "the date and © text should remain with the file and data"
    made = about.get("timestamp")
    day = f", {datetime.datetime.fromtimestamp(made, datetime.UTC):%Y-%m-%d}" if type(made) is int else ""
    return found, f"{about.get('copyright', '')}{day}"[:200]


def dshield(text):
    """Columns with tabs between them: first address, last address, size, and more that is not used here."""
    rows = [line.split("\t") for line in text.splitlines() if line[:1].isdigit()]
    return [f"{row[0]}/{row[2]}" for row in rows if len(row) > 2], ""


def plain(text):
    """An address or a network at the beginning of each line"""
    lines = (line.partition("#")[0].partition(";")[0].split() for line in text.splitlines())
    return [words[0] for words in lines if words], ""


@dataclass(frozen=True)
class Source:
    links: tuple
    read: callable
    least: int
    most: int


SOURCES = {
    # 1,768 and 91 entries in December 2026
    "spamhaus": Source(
        ("https://www.spamhaus.org/drop/drop_v4.json", "https://www.spamhaus.org/drop/drop_v6.json"),
        spamhaus,
        300,
        20_000,
    ),
    "dshield": Source(("https://feeds.dshield.org/block.txt",), dshield, 5, 1000),  # 20 entries
    "link": Source((), plain, 1, 50_000),
}


def wanted(site):
    """The sources that are on: {name: links}"""
    a = site.attackers
    found = {name: list(SOURCES[name].links) for name in ("spamhaus", "dshield") if getattr(a, name)}
    return {**found, **({"link": [a.link]} if a.link else {})}


def usable(words, site):
    """The networks among these words, each only once. Nothing very large, and nothing that is not on the internet, or a
    mistake in a list could cut off the home itself. The same again makes no difference."""
    found = set()
    for word in words:
        try:
            net = ipaddress.ip_network(word, strict=False)
        except (ValueError, TypeError):
            continue
        if getattr(net.network_address, "scope_id", None) is not None:
            continue  # Python takes any text behind a "%"
        known = net.prefixlen >= WIDEST[net.version] and net.subnet_of(EVERYBODY[net.version]) and net.is_global
        others = (*NOBODY, site.inside, site.sync) if net.version == 4 else ()
        if known and not any(net.overlaps(other) for other in others):
            found.add(net)
    return [str(n) for n in sorted(found, key=lambda n: (n.version, n))]


def joined(networks, version):
    """Without those that are part of another one, which a set of intervals refuses"""
    nets = (ipaddress.ip_network(n) for n in networks)
    return list(ipaddress.collapse_addresses(n for n in nets if n.version == version))


def check(name, networks, before, now):
    """before: what is known about the last one from the same place."""
    if len(networks) < SOURCES[name].least:
        raise Useless("too-small")
    if len(networks) > SOURCES[name].most:
        raise Useless("too-large")
    for version, everybody in EVERYBODY.items():
        if sum(n.num_addresses for n in joined(networks, version)) > SHARE * everybody.num_addresses:
            raise Useless("too-wide")
    recent = 0 <= now - before.get("at", 0) < BELIEVE_SECONDS
    if len(networks) < SHRINK * before.get("count", 0) and recent:
        raise Useless("shrunk")


# ---- what is here


def about(root, file):
    """What is in one of the files above. A damaged one counts as empty."""
    found = read_json(root / file, {})
    return found if isinstance(found, dict) else {}


KNOWN = {"id": str, "count": int, "links": list, "at": int, "notice": str}


def here(state):
    """Every list that is here, also one that is turned off: {name: {"id", "count", "links", "at", "notice"}}"""
    lists = state.get("lists")
    return {
        name: known
        for name, known in (lists.items() if isinstance(lists, dict) else ())
        if isinstance(known, dict) and all(type(known.get(k)) is kind for k, kind in KNOWN.items())
    }


def in_use(site, state):
    """Those that are still wanted"""
    links = wanted(site)
    return {name: known for name, known in here(state).items() if known["links"] == links.get(name)}


def tries(root):
    """{name: {"at", "links", "problem"}}"""
    found = {**about(root, TRIED_KEPT), **about(root, TRIED)}
    return {name: last for name, last in found.items() if isinstance(last, dict) and type(last.get("at")) is int}


def identity(lists):
    """With the time, so that the other router also learns that the same list was confirmed again."""
    return " ".join(f"{name}={known['id']}@{known['at']}" for name, known in sorted(lists.items())) or None


def there(site, root=Path("/")):
    """What the router tells the other one about its lists."""
    return identity(in_use(site, about(root, STATE)))


def problems(site, tried, active):
    """{name: why the last try did not work}"""
    links = wanted(site) if active else {COPY: []}
    return {n: t["problem"] for n, t in tried.items() if t.get("problem") and t.get("links") == links.get(n)}


def rested(last, now, seconds):
    return not 0 <= now - last.get("at", 0) < seconds


def to_fetch(site, state, tried, now):
    """The sources that it is time to ask. One that was just turned on, or has another link, does not wait."""
    lists, found = in_use(site, state), {}
    for name, links in wanted(site).items():
        last = tried.get(name, {})
        # a date in the future comes from a wrong clock
        fresh = name in lists and 0 <= now - lists[name]["at"] < DAY
        if not fresh and (last.get("links") != links or rested(last, now, RETRY_SECONDS)):
            found[name] = links
    return found


def due(site, state, tried, now, active, online, theirs=None):
    """Is it time to get any? theirs: the identity of what the active router uses, if this is the other one."""
    if active:
        return online and bool(to_fetch(site, state, tried, now))
    # Not if this one only has more: the other router may be new, and unable to get a list that is still here.
    missing = set((theirs or "").split()) - set((identity(in_use(site, state)) or "").split())
    return bool(wanted(site) and missing) and rested(tried.get(COPY, {}), now, COPY_SECONDS)


# ---- the firewall's sets


def elements(site, state, networks):
    """The nft commands that put the lists into the firewall's sets."""
    lists, lines = in_use(site, state), []
    for set_name, version, names in ATTACKERS:
        # two lists may name the same network
        found = joined([n for name in names if name in lists for n in networks.get(name, ())], version)
        lines.append(f"flush set inet routemox {set_name}")
        lines += [f"add element inet routemox {set_name} {{ {', '.join(map(str, found))} }}"] if found else []
    return "".join(f"{line}\n" for line in lines)


def load(site, root=Path("/"), run=run):
    """Fill the sets. The firewall works without it too, so a failure stops nothing."""
    file = root / ELEMENTS
    write(file, elements(site, about(root, STATE), about(root, NETWORKS)).encode())
    return run("nft", "--file", str(file)).returncode == 0


def noted(name, run):
    """What is in one of the sets that the firewall fills itself: [(words, seconds since the last packet, packets)]"""
    done = run("nft", "--json", "list", "set", "inet", "routemox", name)
    try:
        parts = json.loads(done.stdout)["nftables"] if done.returncode == 0 else []
        found = [e["elem"] for part in parts for e in part.get("set", {}).get("elem", ())]
        return [
            (
                e["val"]["concat"] if isinstance(e["val"], dict) else [e["val"]],
                REMEMBER - e["expires"],
                e["counter"]["packets"],
            )
            for e in found
        ]
    except (ValueError, KeyError, TypeError):
        return []


def memory(run=run):
    """nft commands that bring back what the firewall noted about devices, for a table that is made anew."""
    commands = []
    for name in (SUSPECTS, *REACHED.values()):
        found = [
            f"{' . '.join(words)} expires {max(1, REMEMBER - ago)}s counter packets {packets} bytes 0"
            for words, ago, packets in noted(name, run)
        ]
        # one argument of a command can have 128 kB (execve(2))
        for part in itertools.batched(found, MOST_REACHED // 2, strict=False):
            commands.append(f"add element inet routemox {name} {{ {', '.join(part)} }}")
    return commands


def reached(run=run):
    """Which devices tried to reach one of these networks within the last day, the newest first:
    [{"mac", "ago": seconds, "times": packets, "to": [{"address", "times"}]}]. Addresses may be missing if there were
    very many."""
    found = {words[0]: {"mac": words[0], "ago": ago, "times": n, "to": []} for words, ago, n in noted(SUSPECTS, run)}
    for name in REACHED.values():
        for (mac, address), _, packets in sorted(noted(name, run), key=lambda one: one[1]):
            if mac in found:
                found[mac]["to"].append({"address": address, "times": packets})
    return sorted(found.values(), key=lambda device: device["ago"])


# ---- getting them


def describe(networks, links, at, notice):
    digest = hashlib.sha256(" ".join(networks).encode()).hexdigest()[:12]
    return {"id": digest, "count": len(networks), "links": links, "at": at, "notice": notice}


class Attackers:
    """The keyword arguments are replaced in tests."""

    def __init__(self, changes, *, fetch=download.fetch, run=run, clock=time.time):
        self.changes, self.root = changes, changes.root
        self.fetch, self.run, self.clock = fetch, run, clock

    def renew(self, active):
        """Get the newest lists. Returns {name: why that did not work}."""
        lock = self.root / LOCK
        lock.parent.mkdir(parents=True, exist_ok=True)
        with lock.open("w") as file:
            try:
                fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return {COPY: "busy"}
            site, now, found = self.changes.site(), int(self.clock()), {}
            ways = to_fetch(site, about(self.root, STATE), tries(self.root), now) if active else {COPY: []}
            for name, links in ways.items():
                try:
                    self.note(name, links, now)  # first, or nobody would know that they were asked
                    problem = self.get(name, links, now) if active else self.copy(site)
                except Useless as error:
                    problem = str(error)
                except OSError as error:
                    print(f"{type(error).__name__} {error}", flush=True)
                    problem = "not-saved"
                except Exception as error:  # noqa: BLE001 - whatever is in one list, the others must go on
                    print(f"{name}: {type(error).__name__} {error}", flush=True)
                    problem = "not-readable"
                if problem:
                    found[name] = problem
                    self.note(name, links, now, problem)
            return found

    def note(self, name, links, now, problem=None):
        tried = {**tries(self.root), name: {"at": now, "links": links, "problem": problem}}
        write(self.root / TRIED, json.dumps(tried).encode())
        with contextlib.suppress(OSError):
            write(self.root / TRIED_KEPT, json.dumps(tried).encode())

    def get(self, name, links, now):
        words, notices = [], []
        for link in links:
            some, notice = SOURCES[name].read(self.fetch(link, LARGEST))
            words += some
            notices += [notice] if notice else []
        site = self.changes.site()
        networks = usable(words, site)
        check(name, networks, in_use(site, about(self.root, STATE)).get(name, {}), now)
        return self.save({name: (networks, describe(networks, links, now, "; ".join(notices)))})

    def copy(self, site):
        try:
            theirs = self.changes.partner("attackers")
        except Unreachable as error:
            raise Useless("no-answer") from error
        found, links = {}, wanted(site)
        try:
            for name, known in theirs["lists"].items():
                if known["links"] == links.get(name):
                    networks = usable(theirs["networks"][name], site)
                    check(
                        name, networks, {}, 0
                    )  # not against the last one here: the other router has done that already
                    if type(known["at"]) is not int:
                        raise Useless("damaged")
                    found[name] = networks, describe(networks, links[name], known["at"], str(known["notice"])[:500])
        except (KeyError, TypeError, AttributeError) as error:
            raise Useless("damaged") from error
        return self.save(found)

    def save(self, found):
        """found: {name: (networks, what is known about them)}. If nft refuses them, the last good lists stay."""
        with self.alone():
            site = self.changes.site()  # it may have changed during the download
            links, state = wanted(site), about(self.root, STATE)
            found = {name: one for name, one in found.items() if one[1]["links"] == links.get(name)}
            # one that is turned off stays here, for when it is turned on again
            lists = {**here(state), **{name: known for name, (_, known) in found.items()}}
            networks = about(self.root, NETWORKS) | {name: nets for name, (nets, _) in found.items()}
            networks = {name: networks.get(name, []) for name in lists}
            tried = self.root / f"{TRIED}.nft"
            write(tried, elements(site, {"lists": lists}, networks).encode())
            if self.run("nft", "--check", "--file", str(tried)).returncode != 0:
                return "not-loaded"
            # the networks first: they were checked, so they do no harm should the power fail before the second file
            write(self.root / NETWORKS, json.dumps(networks).encode())
            write(self.root / STATE, json.dumps({"lists": lists}).encode())
            return None if load(site, self.root, self.run) else "not-loaded"

    @contextlib.contextmanager
    def alone(self):
        """While no settings change, which fills the sets too"""
        from routemox.change import Refused  # noqa: PLC0415 - that file needs this one

        with contextlib.ExitStack() as stack:
            for left in reversed(range(LOCK_TRIES)):
                try:
                    stack.enter_context(self.changes.lock())
                    break
                except Refused:
                    if not left:
                        raise Useless("busy") from None
            yield

    def give(self):
        """For the other router."""
        lists, networks = in_use(self.changes.site(), about(self.root, STATE)), about(self.root, NETWORKS)
        return {"lists": lists, "networks": {name: networks[name] for name in lists if name in networks}}
