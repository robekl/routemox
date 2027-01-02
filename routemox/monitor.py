"""Answers monitoring systems: /metrics for Prometheus, and JSON for Home Assistant and for scripts. Nothing can be
changed here.

It reads what the watch service writes down anyway. So that service, which decides about failovers, never gets a request
from the network. nginx reads the request and passes on only the address, the key, and whether HTTPS was used, with SCGI
(python.ca/scgi/protocol.txt). systemd starts this program with the first request, and it ends like those of the web
page. It has no rights and no network. It imports little on purpose: a monitoring system keeps it running all the time.
"""

import json
import os
import socket
import time
from pathlib import Path

from routemox import connection, faults, foreign, keys
from routemox.ondemand import answer_each, given_socket

RUN = Path("/run/routemox")
KEYS = Path("/etc/routemox") / keys.FILE
PLACES = Path("/etc/routemox/places.json")  # the networks and the routers, from generate/services.py
LISTED = "listed.json"  # all devices, from timeline.py
USED = "used.json"  # in the folder that systemd gives this program
ACTIVE = "MASTER"  # the same as in handover.py, checked by a test
FRESH_SECONDS = 3  # this one too
LISTED_SECONDS = 660  # the idle router makes a new list every 5 minutes, the active one every 30 seconds
TRAFFIC_SECONDS = 30  # there is a new point every 6 seconds
SILENT_SECONDS = 10  # no more lookups after one that failed
USE_SECONDS = 3600  # the last use of a key is written down this often at most
LONGEST = 16_384  # bytes of a request: nginx takes headers of up to 8 KB
ANSWER_SECONDS = 2
SYNCED = "hot-standby"  # what Kea calls it when both DHCP servers have the same leases


class NoReport(Exception):
    """The watch service does not run, so nothing is known."""

    text = "The watch service of this router does not run, so nothing is known.\n"


class NotActive(NoReport):
    """This router does not know the connections."""

    text = "Only the active router knows the connections. Ask at the gateway address.\n"


class NoAnswer(NoReport):
    """The program that asks the kernel does not answer."""

    text = "The connection could not be looked up. The router's log says more.\n"


class NoQuestion(Exception):
    """What was asked for cannot be read."""


class NoList(NoReport):
    """There is no list of devices, or only an old one."""

    text = "Nobody knows which devices are here: the DHCP server does not answer, or the router has just started.\n"


def read_json(file):
    try:
        found = json.loads(file.read_text())
    except (OSError, ValueError, RecursionError):
        return {}
    return found if isinstance(found, dict) else {}


def routers(folder, now):
    """{router: its newest report, and whether it `answers`}. This router's own is the first."""
    mine, partner = read_json(folder / "status.json"), read_json(folder / "partner.json")
    if not fresh(mine, now):
        raise NoReport
    found = {mine["router"]: {**mine, "answers": True}}
    if mine.get("pair"):
        found["b" if mine["router"] == "a" else "a"] = {**partner, "answers": fresh(partner, now)}
    return found


def fresh(report, now):
    return bool(report) and abs(now - report["at"]) <= FRESH_SECONDS


def active(found):
    """The router that is active, if one says so now."""
    return next((name for name, r in found.items() if r["answers"] and r.get("role") == ACTIVE), None)


def traffic(folder, now, found):
    """What this router measured, while it is the active one."""
    here = read_json(folder / "metrics.json").get("now") if active(found) == next(iter(found)) else None
    return here if here and 0 <= now - here["at"] <= TRAFFIC_SECONDS else {}


# ---- Prometheus


def escaped(text):
    return str(text).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


class Page:
    """The text format, version 0.0.4 (prometheus.io, "Exposition formats")."""

    TYPE = "text/plain; version=0.0.4; charset=utf-8"

    def __init__(self):
        self.lines = []

    def add(self, name, about, values, kind="gauge"):
        """values: [({label: text}, a number, or None if it is not known)]"""
        known = [(labels, value) for labels, value in values if value is not None]
        if known:
            self.lines += [f"# HELP routemox_{name} {about}", f"# TYPE routemox_{name} {kind}"]
        for labels, value in known:
            inside = ",".join(f'{k}="{escaped(v)}"' for k, v in labels.items())
            self.lines.append(f"routemox_{name}{f'{{{inside}}}' if inside else ''} {value + 0}")  # True is 1

    def one(self, name, about, value, kind="gauge"):
        self.add(name, about, [({}, value)], kind)

    def text(self):
        return "\n".join(self.lines) + "\n"


def metrics(folder, now, _=None):
    found, page = routers(folder, now), Page()
    here, first = active(found), next(iter(found.values()))
    every = [({"router": name}, r) for name, r in sorted(found.items())]
    there = [(labels, r) for labels, r in every if r["answers"]]

    about = [
        ({**labels, "container": r.get("container") or "", "version": r.get("program") or ""}, 1) for labels, r in there
    ]
    page.add("info", "The container and the version of Routemox of each router that answers.", about)
    page.add("router_answers", "1 if this router answers.", [(labels, r["answers"]) for labels, r in every])
    page.add(
        "router_active", "1 if this is the active router.", [(labels, labels["router"] == here) for labels, _ in every]
    )
    held = [(labels, bool(r.get("held"))) for labels, r in there]
    page.add("router_maintenance", "1 while this router is in maintenance.", held)
    wrong = [({**labels, "fault": name}, name in faults.current(r)) for labels, r in there for name in faults.ALL]
    page.add("router_fault", "1 while this is wrong with the router.", wrong)
    page.one(
        "internet_up", "1 while the active router has internet access.", bool(here and found[here].get("internet"))
    )
    if len(found) > 1:
        page.one("leases_synced", "1 while both DHCP servers have the same leases.", first.get("leases") == SYNCED)
    page.one("settings_waiting", "1 while a change of the settings waits to be confirmed.", bool(first["unconfirmed"]))

    measured = traffic(folder, now, found)
    values = measured.get("values", {})
    # Each router counts for itself, and goes on from its own number when it becomes active again. Without its name,
    # both would be one counter that jumps.
    mine = {"router": next(iter(found))}
    counted = lambda part: [(mine, measured.get(part))]  # noqa: E731
    page.add("wan_receive_bytes_total", "Bytes that came in through the WAN card.", counted("received"), "counter")
    page.add("wan_transmit_bytes_total", "Bytes that left through the WAN card.", counted("sent"), "counter")
    delay, loss = over(values.get("delay"), 1000), over(values.get("loss"), 100)
    page.one("internet_delay_seconds", "Delay of pings to the DNS servers on the internet.", delay)
    page.one("internet_loss_ratio", "Share of these pings without an answer, from 0 to 1.", loss)
    tins = [
        ({**mine, "direction": way, "tin": tin}, t)
        for way, of in measured.get("tins", {}).items()
        for tin, t in of.items()
    ]
    for name, part, words, kind in (
        ("delay_seconds", "wait", "Average time that packets wait in this CAKE tin.", "gauge"),
        (
            "arrived_bytes_total",
            "bytes",
            "Bytes that came into this CAKE tin, those of dropped packets too.",
            "counter",
        ),
        ("dropped_packets_total", "dropped", "Packets that this CAKE tin dropped.", "counter"),
    ):
        page.add(f"cake_{name}", words, [(labels, t[part]) for labels, t in tins], kind)

    networks = {}
    for d in listed(folder, now).get("devices", []):
        if d["network"]:
            networks[d["network"]] = networks.get(d["network"], 0) + bool(d.get("lease", d["here"]))
    page.add("devices", "Devices with a valid DHCP lease.", [({"network": n}, c) for n, c in sorted(networks.items())])
    return page.text()


def over(value, by):
    return None if value is None else round(value / by, 6)


# ---- JSON. A later version may only add fields: programs of other people read this


def status(folder, now, _=None):
    found = routers(folder, now)
    here, first = active(found), next(iter(found.values()))
    values = traffic(folder, now, found).get("values", {})
    rates = {way: None if values.get(way) is None else round(values[way] * 1000) for way in ("down", "up")}
    return {
        "active": here,
        "internet": {
            "up": bool(here and found[here].get("internet")),
            "download_bits_per_second": rates["down"],
            "upload_bits_per_second": rates["up"],
            "delay_ms": values.get("delay"),
            "loss_percent": values.get("loss"),
        },
        "routers": {
            name: {
                "answers": r["answers"],
                "active": name == here,
                "maintenance": bool(r.get("held")) if r["answers"] else None,
                "faults": faults.current(r) if r["answers"] else None,
                "version": r.get("program"),
                "container": r.get("container"),
            }
            for name, r in sorted(found.items())
        },
        "leases_synced": first.get("leases") == SYNCED if len(found) > 1 else None,
        "settings_waiting": bool(first["unconfirmed"]),
    }


def devices(folder, now, _=None):
    routers(folder, now)  # or the list could be from long ago
    known = listed(folder, now)
    if not known:
        raise NoList
    return known


def listed(folder, now):
    """Nothing if it is old: while the DHCP server does not answer, nobody knows who is here."""
    known = read_json(folder / LISTED)
    return known if known and abs(now - known["at"]) <= LISTED_SECONDS else {}


# ---- who is behind a port of the WAN address


def question(query):
    """The values in the address, each once and in its right form: [protocol, outside, its port, wan or None, its
    port]"""
    given = {}
    for part in query.split("&"):
        name, _, value = part.partition("=")
        if name in given or name not in ("protocol", "outside", "outside_port", "wan", "wan_port"):
            raise NoQuestion
        given[name] = value.replace("%3A", ":").replace("%3a", ":")  # many programs write an IPv6 address this way
    addresses = [connection.normal(given[name]) if name in given else None for name in ("outside", "wan")]
    ports = [given.get(name, "") for name in ("outside_port", "wan_port")]
    ports = [int(p) if p.isascii() and p.isdigit() and len(p) <= 5 else None for p in ports]  # noqa: PLR2004
    asked = [given.get("protocol", "").lower(), addresses[0], ports[0], addresses[1], ports[1]]
    if "wan" in given and addresses[1] is None:
        raise NoQuestion
    if ":" in (addresses[0] or "") and addresses[1] is None:  # IPv6 has no NAT, so this names the device
        raise NoQuestion
    try:
        return connection.checked(asked)
    except ValueError as error:
        raise NoQuestion from error


def whose(folder, now, address, places):
    """{"mac", "name", "network", "router"} of an address at home, each None if it is not known"""
    nobody = {"mac": None, "name": None, "network": None, "router": None}
    nobody["network"] = next(
        (name for net, size, name in places.get("networks", ()) if within(address, net, size)), None
    )
    if address in places.get("routers", {}):
        return {**nobody, "router": places["routers"][address]}
    if address in places.get("vpn", {}):
        return {**nobody, "name": places["vpn"][address]}
    found = []
    for d in listed(folder, now).get("devices", []):
        six = next((a for a in d.get("ipv6") or () if a["address"] == address), None)
        if six:
            found.append((six["last_seen"], d, six["network"]))
        elif d["address"] == address:
            found.append((now if d["here"] else d["last_renewal"] or 0, d, d["network"]))
    if not found:
        return nobody
    _, d, network = max(found, key=lambda one: one[0])
    return {**nobody, "mac": d["mac"], "name": d["name"] or None, "network": network or nobody["network"]}


def within(address, network, size):
    """Is it in the network? Without `ipaddress`, to stay small."""
    parts = [socket.inet_pton(socket.AF_INET6 if ":" in a else socket.AF_INET, a) for a in (address, network)]
    if len(parts[0]) != len(parts[1]):
        return False
    one, other = map(int.from_bytes, parts)
    return (one ^ other) >> (8 * len(parts[0]) - size) == 0


silent = {"until": 0}  # the program that asks the kernel, after a failure


def behind(folder, now, query):
    """Which device has this connection? The sensor sees it from outside, where every device has one address."""
    asked = question(query)
    found = routers(folder, now)
    here = next(iter(found))
    if active(found) != here:
        raise NotActive
    if 0 < silent["until"] - now <= SILENT_SECONDS:  # or many questions at once would keep everybody else waiting
        raise NoAnswer
    try:
        side = connection.ask(*asked)
    except (OSError, ValueError) as error:
        print(f"{type(error).__name__} {error}", flush=True)
        silent["until"] = now + SILENT_SECONDS
        raise NoAnswer from error
    about = {"inside_address": None, "inside_port": None, "opened_from": None}
    who = {"mac": None, "name": None, "network": None, "router": None}
    if side:
        about = {"inside_address": side["address"], "inside_port": side["port"], "opened_from": side["opened_from"]}
        who = whose(folder, now, side["address"], read_json(PLACES)) | ({"router": here} if side["own"] else {})
    return {"found": bool(side), **about, **who}


# ---- requests

WAYS = {  # address: (what a key must be allowed to read, what answers, the content type)
    "/metrics": (keys.STATUS, metrics, Page.TYPE),
    "/api/v1/status": (keys.STATUS, status, "application/json"),
    "/api/v1/devices": (keys.DEVICES, devices, "application/json"),
    "/api/v1/connection": (keys.CONNECTIONS, behind, "application/json"),
}
WORDS = {
    200: "OK",
    400: "Bad Request",
    401: "Unauthorized",
    403: "Forbidden",
    404: "Not Found",
    500: "Internal Server Error",
    503: "Service Unavailable",
}
TEXT = "text/plain; charset=utf-8"
QUESTION = (
    "This needs protocol (tcp or udp), outside, outside_port and wan_port, and for IPv6 also wan, the address of the "
    "device. For example: /api/v1/connection?protocol=tcp&outside=192.0.2.7&outside_port=443&wan_port=41003\n"
)


def response(code, text, kind=TEXT, *more):
    head = [f"Status: {code} {WORDS[code]}", f"Content-Type: {kind}", "Cache-Control: no-store"]
    return ("\r\n".join([*head, "X-Content-Type-Options: nosniff", *more, "", ""]) + text).encode()


def asks_for_a_key(code, text, error=None):
    """RFC 6750, section 3: without a key, no error is named."""
    header = 'WWW-Authenticate: Bearer realm="Routemox"' + (f', error="{error}"' if error else "")
    return response(code, text, TEXT, header)


def uses(folder):
    """{hash of a key: when it was used last}. The page reads this with more rights than the program that wrote it, so
    only what has the right form counts."""
    return {k: at for k, at in foreign.read(folder / USED).items() if type(at) is int and at >= 0}


class Monitor:
    def __init__(self, folder=RUN, file=KEYS, kept=None, clock=time.time):
        """kept: the folder where the last use of each key is written down"""
        self.folder, self.file, self.kept, self.clock = folder, file, kept, clock
        self.before = {}

    def answer(self, asked):
        """asked: what nginx passes on, see `MONITORING` in generate/services.py"""
        if asked.get("HTTPS") != "on":  # whoever sent a key has shown it to the network, and must notice
            return response(403, "Use https:// here. Over HTTP, others on the network could read the key.\n")
        known, given = keys.read(self.file), asked.get("AUTHORIZATION", "")
        key = keys.whose(known, given)
        if not key:
            return asks_for_a_key(401, "This needs a key.\n", "invalid_token" if given else None)
        self.note(known, key)
        if asked.get("PATH") not in WAYS:
            return response(404, "There is no such address.\n")
        reads, act, kind = WAYS[asked["PATH"]]
        if reads not in key["reads"]:
            return asks_for_a_key(403, "This key may not read that.\n", "insufficient_scope")
        try:
            found = act(self.folder, self.clock(), asked.get("QUERY", ""))
        except NoQuestion:
            return response(400, QUESTION)
        except NoReport as missing:
            return response(503, missing.text)
        return response(200, found if isinstance(found, str) else json.dumps(found, ensure_ascii=False) + "\n", kind)

    def note(self, known, key):
        """Write down when a key was used last, so that people see which one they no longer need. A full disk is no
        reason to refuse an answer."""
        if not self.kept:
            return
        now = int(self.clock())
        if not self.before:  # since this program started; only it writes this file
            self.before = uses(self.kept)
        if 0 <= now - self.before.get(key["hash"], 0) < USE_SECONDS:
            return
        there = {k["hash"] for k in known.values()}
        new = self.kept / f"{USED}.new"
        self.before = {k: at for k, at in {**self.before, key["hash"]: now}.items() if k in there}
        try:
            new.write_text(json.dumps(self.before))
            new.replace(self.kept / USED)
        except OSError as error:
            print(f"{USED}: {error}", flush=True)


def request(connection):
    """{name: value} of an SCGI request, or None if it is none"""
    with connection.makefile("rb") as file:
        start = b""
        while not start.endswith(b":"):
            one = file.read(1)
            if not one or len(start) > len(str(LONGEST)):  # it ended, or is no number that could count
                return None
            start += one
        size = start[:-1]
        if not size.isdigit() or int(size) > LONGEST:
            return None
        data = file.read(int(size) + 1)
    if len(data) != int(size) + 1 or data[-2:] != b"\0,":
        return None
    words = data[:-2].decode("latin-1").split("\0")
    return None if len(words) % 2 else dict(zip(words[::2], words[1::2], strict=True))


def safely(monitor, asked):
    """Whatever is wrong with one answer, the next visitor gets theirs."""
    try:
        return monitor.answer(asked)
    except Exception as error:  # noqa: BLE001
        print(f"{asked.get('PATH')!r}: {type(error).__name__} {error}", flush=True)
        return response(500, "That did not work. The router's log says more.\n")


def serve(opened, monitor, quiet=None):
    """nginx has all of a request before it connects."""

    def answer(connection):
        connection.settimeout(ANSWER_SECONDS)
        asked = request(connection)
        if asked is not None:
            connection.sendall(safely(monitor, asked))

    answer_each(opened, answer, quiet)


if __name__ == "__main__":
    folder = os.environ.get("STATE_DIRECTORY")
    serve(given_socket(), Monitor(kept=Path(folder) if folder else None))
