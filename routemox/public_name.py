"""Dynamic DNS: a name of somebody's own always leads to this home, also after the provider changed the address.

Only the active router does it. What the DNS provider was last told is remembered, because providers block whoever sends
the same address again and again, and the other router hears it too. The providers themselves are in providers.py."""

import contextlib
import json

from routemox import providers
from routemox.machine import read_json, run, write

SECRET = "secrets/dns-provider"  # noqa: S105 - a file below /etc/routemox
NAME = "public-name.json"
TRY_AGAIN_SECONDS = (60, 300, 1800, 3600)  # after it failed once, twice, or more often
TELL_AFTER = 3  # attempts
# A record can also be changed or deleted at the provider. Asking again does no harm where the router compares first,
# and some of the others delete a name that was not updated for a month.
AGAIN_SECONDS = {"cloudflare": 86400}
AGAIN_ANYWAY_SECONDS = 25 * 86400

WORDS = {
    **providers.WORDS,
    "not-public": "Your internet provider gives this router an IPv4 address that cannot be reached from the internet "
    "(CGNAT, or another router in front of this one). So a name for it would lead nowhere. If you have IPv6, turn on "
    "the IPv6 address.",
    "no-secret": "No token or password for the DNS provider is saved.",
}


def bound(access):
    """What a saved token belongs to. With another provider, server or user it does not count, or somebody at a browser
    that was left signed in could have it sent to a server of their own."""
    return " ".join((access.service, access.server or "-", access.user or "-"))


def pack(access, secret):
    return json.dumps({"for": bound(access), "secret": secret})


def unpack(text, access):
    """The token, or None if it belongs to something else"""
    try:
        found = json.loads(text)
        return found["secret"] if found["for"] == bound(access) else None
    except (ValueError, KeyError, TypeError):
        return None


def addresses(site, run=run):
    """({"A": text, "AAAA": text}, problem): the addresses at which this router is reached from the internet now. None
    instead of a text: the router's own record of this kind is to go. A kind that is missing is not known now, and its
    record stays."""
    try:
        cards = {c.get("ifname"): c.get("addr_info", []) for c in json.loads(run("ip", "-j", "address", "show").stdout)}
    except (OSError, ValueError):
        return {}, None

    def of(card, family):
        # one that is not checked yet, or that the provider has replaced, is not the address of now
        return [
            a["local"]
            for a in cards.get(card, [])
            if a.get("family") == family
            and a.get("scope") == "global"
            and not (a.get("tentative") or a.get("deprecated") or a.get("preferred_life_time") == 0)
        ]

    four, found = of("wan", "inet"), {}
    if four:
        found["A"] = next(filter(providers.reachable, four), None)
    if not site.public_name.ipv6:
        found["AAAA"] = None
    else:
        # the gateway's address in the block from the provider stays the same at a failover
        six = [*of(site.way_in.interface, "inet6"), *of("wan", "inet6")]
        if public := next(filter(providers.reachable, six), None):
            found["AAAA"] = public
    return found, "not-public" if four and not any(found.values()) else None


class PublicName:
    """The keyword arguments are replaced in tests."""

    def __init__(self, changes, *, run=None, clock=None, fetch=providers.fetch):
        self.changes, self.run, self.clock, self.fetch = changes, run or changes.run, clock or changes.clock, fetch
        self.files = changes.running / NAME, changes.kept / NAME

    def target(self, site):
        """With another provider or name, everything starts anew."""
        return f"{bound(site.dns_provider)} {site.public_name.name}"

    def token(self):
        """Which token this is: the time when it was saved, the same on both routers"""
        return self.changes.private().get(SECRET, {"at": 0})["at"]

    def state(self, site):
        """addresses: what the provider was told. ours: {kind: [every address that a record of the router may have]},
        also after an answer that was lost. With a new token, only the failures are forgotten. With a full disk, the
        newest is only in memory."""
        target, token = self.target(site), self.token()
        found = (read_json(file, {}) for file in self.files)
        state = next((f for f in found if isinstance(f, dict) and f.get("for") == target), {"for": target})
        if state.get("token") != token:
            state = {part: state[part] for part in LASTING if part in state}
        return {"tries": 0, **state, "token": token}

    def keep(self, state):
        memory, disk = self.files
        try:
            write(disk, json.dumps(state).encode())
            memory.unlink(missing_ok=True)
        except OSError:
            write(memory, json.dumps(state).encode())

    def send(self, replace=None):
        """Tell the provider. Returns the state afterward. replace: {kind: address}: records that the router did not
        make, which a person has seen and wants replaced."""
        site = self.changes.site()
        state, now = self.state(site), self.clock()
        wanted, problem = addresses(site, self.run)
        before, ours = state.get("addresses") or {}, state.get("ours") or {}
        if not differs(before, wanted) and not any(wanted.values()):
            return state | ({"problem": problem} if problem else {})
        lasting = {part: state[part] for part in LASTING if part in state} | {"token": state["token"]}
        # Written down first: whatever happens to this program, the next attempt has to wait. And if the provider does
        # it but its answer is lost, the record is the router's all the same
        lasting["ours"] = ours | {k: [*dict.fromkeys([*ours.get(k, []), a])][-3:] for k, a in wanted.items() if a}
        failed = {**lasting, "tries": state["tries"] + 1, "tried": now}
        self.keep(failed | {"problem": "no-answer"})
        try:
            self.tell(site, wanted, ours, replace)
            told = {kind: address for kind, address in {**before, **wanted}.items() if address}
            since = state.get("since", now) if told == before else now
            mine = {kind: [address] for kind, address in told.items()}
            state = lasting | {"addresses": told, "ours": mine, "at": now, "since": since, "tries": 0}
        except providers.Failed as error:
            # it changed nothing then, so what was only tried is not the router's
            refused = {"ours": ours} if error.code in providers.FINAL else {}
            state = failed | refused | {"problem": error.code, "after": error.after, "taken": error.taken}
        except Exception as error:  # noqa: BLE001 - an answer may have any form
            print(f"the DNS provider's answer: {type(error).__name__}", flush=True)  # without its text
            state = failed | {"problem": "strange", "after": providers.STRANGE_SECONDS}
        self.keep(state)
        if site.pair:
            with contextlib.suppress(OSError):  # or after a failover it may send the same address once more
                self.changes.partner("named", state)
        return state

    def tell(self, site, wanted, ours, replace):
        try:
            secret = unpack((self.changes.folder / SECRET).read_text(), site.dns_provider)
        except OSError:
            secret = None
        if not secret:
            raise providers.Failed("no-secret")
        provider = providers.PROVIDERS[site.dns_provider.service](site.dns_provider, secret, self.fetch)
        provider.set_addresses(site.public_name.name, wanted, ours, replace)

    def hear(self, given):
        """The other router has told the provider, or tried to. The newer of what both know counts."""
        site = self.changes.site()
        if site.public_name.update and given.get("for") == self.target(site) and when(given) >= when(self.state(site)):
            self.keep({part: given[part] for part in PARTS if part in given})


# What the state has. Never the token itself: everybody on the router can read it. LASTING: also with a new token
LASTING = ("for", "addresses", "ours", "at", "since")
PARTS = (*LASTING, "token", "tries", "tried", "problem", "after", "taken")


def when(state):
    return max(state.get("at", 0), state.get("tried", 0))


def differs(told, wanted):
    """Only in what is known now: right after a failover, the IPv6 address comes later than the other one."""
    return any(told.get(kind) != address for kind, address in wanted.items())


def due(service, state, wanted, now):
    """Is it time to tell the provider? wanted: the addresses now"""
    told = state.get("addresses") or {}
    if not differs(told, wanted) and not any(wanted.values()):
        return False
    if state.get("problem"):
        if state["problem"] in providers.FINAL:
            return False  # until the settings or the token change, which is another target
        wait = TRY_AGAIN_SECONDS[min(state.get("tries", 1), len(TRY_AGAIN_SECONDS)) - 1]
        return not 0 <= now - state.get("tried", 0) < max(wait, state.get("after", 0))
    if differs(told, wanted):
        return True
    return not 0 <= now - state.get("at", 0) < AGAIN_SECONDS.get(service, AGAIN_ANYWAY_SECONDS)
