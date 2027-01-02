"""The real web page with made-up routers, devices and traffic: `make example` prints how to sign in.

Nothing outside a temporary folder is touched. A number behind the command is the port to use.
"""

import base64
import json
import logging
import math
import random
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import waitress
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from routemox import (
    accounts,
    alerts,
    attackers,
    blocked,
    blocklist,
    control,
    keys,
    link,
    metrics,
    release,
    seen,
    settings,
    timeline,
    web,
)  # noqa: E402
from routemox.change import LATER, Changes  # noqa: E402
from routemox.generate.dns import zone
from routemox.handover import ACTIVE, IDLE  # noqa: E402

PASSWORD = "example example"  # noqa: S105
PORT = int(sys.argv[1]) if sys.argv[1:] and __name__ == "__main__" else 8099
SITE = yaml.safe_load((Path(__file__).parent / "data" / "site.yaml").read_text())
SLOW = 1.5  # seconds for using new settings once the page is there, about as on a real router
BEAT = 1
DEVICES = (
    *(("server", "50", 1), ("printer", "51", 1), ("Annes-iPhone", "52", 1), ("living-room-tv", "53", 1), ("", "54", 1)),
    *(("thermostat", "55", 20), ("doorbell", "56", 20), ("Pixel-9", "57", 300)),
)


class Applier:
    wait = 0

    def __init__(self, file):
        self.file = file

    def expect(self, before, after):
        pass

    def apply(self, before, after, extra=(), carry_on=False):
        time.sleep(self.wait)
        self.file.write_text(after)
        return ["dns"] if "fail" in after else []


HOST_KEY = "ssh-ed25519 " + base64.b64encode(b"\0\0\0\x0bssh-ed25519\0\0\0 " + bytes(32)).decode()
LIMITS = 400_000, 9_000  # of traffic shaping, down and up, in kbit/s


def firewall(*command, **_):
    """nft, asked which device tried to reach an attacker, and the programs for keys"""
    if command[0] == "ssh-keygen":
        for end, text in (("", "made up"), (".pub", HOST_KEY)):
            Path(command[-1] + end).write_text(text)
        return subprocess.CompletedProcess(command, 0, "", "")
    if command[0] == "ssh-keyscan":
        return subprocess.CompletedProcess(command, 0, f"{command[-1]} {HOST_KEY}\n", "")
    mac = "02:00:00:00:00:52"
    val = {"suspects": mac, "reached4": {"concat": [mac, "203.0.113.77"]}}.get(command[-1])
    elem = [{"elem": {"val": val, "expires": 80000, "counter": {"packets": 6}}}] if val else []
    return subprocess.CompletedProcess(command, 0, json.dumps({"nftables": [{"set": {"elem": elem}}]}), "")


def make(folder):
    """The control service of router a, in a folder. Router b is another folder."""
    routers = {}
    for name in "ab":
        root = folder / name
        for part in ("etc/routemox/tls", "etc/routemox/secrets", "var/lib/routemox", "run/routemox"):
            (root / part).mkdir(parents=True)
        site = root / "etc/routemox/site.yaml"
        site.write_text(settings.write(SITE))
        (root / "etc/routemox/secrets/email-login").write_text("[smtp.example.com]:587 made:up\n")
        (root / "etc/routemox/secrets/session-key").write_bytes(b"example")
        (root / "etc/routemox/ssh").mkdir()
        (root / "etc/routemox/ssh/host-key.pub").write_text(HOST_KEY)

        def ask(verb, given=None, name=name):
            try:
                return json.loads(json.dumps(routers["b" if name == "a" else "a"].answer(verb, given or {})))
            except Exception as error:
                raise link.Unreachable from error

        routers[name] = Changes(
            name, root=root, run=firewall, partner=ask, applier=Applier(site), settle=lambda site, roles: []
        )
        (root / blocklist.LIST_FILE.lstrip("/")).parent.mkdir(parents=True)
        (root / blocklist.LIST_FILE.lstrip("/")).write_text(zone(["ads.example", "tracker.example"], 1))
        listed = {"id": "x", "names": 70684, "at": int(time.time()) - 8 * 3600, "problem": None}
        (root / blocklist.STATE).write_text(json.dumps(listed))
        lists = {
            name: {"id": "x", "count": count, "links": list(attackers.SOURCES[name].links), "at": at, "notice": notice}
            for name, count, at, notice in (
                ("spamhaus", 1859, int(time.time()) - 30000, "(c) 2026 The Spamhaus Project SLU, 2026-12-27"),
                ("dshield", 20, int(time.time()) - 30000, ""),
            )
        }
        (root / attackers.STATE).write_text(json.dumps({"lists": lists}))
        week = {"address": "10.10.10.58", "network": "home", "last": int(time.time()) - 7 * 86400, "here": False}
        known = {"02:00:00:00:00:52": {"name": "Annes-iPhone"}, "02:00:00:00:00:58": {"name": "old-laptop", **week}}
        (root / "var/lib/routemox/devices.json").write_text(json.dumps(known))
        (root / "var/lib/routemox" / seen.NAME).write_text(json.dumps(addresses(int(time.time()))))
    first = routers["a"]
    first.begin()
    people = accounts.Accounts(first.folder)
    for name, role in (("admin", "admin"), ("viewer", "viewer")):
        account = {"role": role, "once": False, **accounts.hashed(PASSWORD)}
        first.share(accounts.FILE, people.edit(lambda everyone, new={name: account}: everyone.update(new)))
    made = {"by": "admin", "at": int(time.time()) - 86400}
    watchers = {"Prometheus": [keys.STATUS], "Home Assistant": [keys.STATUS, keys.DEVICES]}
    known = {name: {"hash": keys.hashed(name), "reads": reads, **made} for name, reads in watchers.items()}
    first.share(keys.FILE, json.dumps(known).encode())
    beat(routers, time.time())
    for label, key, value in (("Faster line", "download_kbit", LIMITS[0]), ("", "upload_kbit", LIMITS[1])):
        raw = settings.read(first.text())
        raw["connections"]["main"]["shaping"][key] = value
        first.propose(raw, "admin", label=label)
        first.confirm()
        beat(routers, time.time())
    routers["b"].catch_up()
    for r in routers.values():
        happened(r.kept / "events", time.time())
    return routers


def happened(folder, now):
    """Four days of events."""
    phone, tv, pixel = (
        {"mac": f"02:00:00:00:00:{n}", "name": name, "network": network, "address": address}
        for n, name, network, address in (
            ("52", "Annes-iPhone", "home", "10.10.10.52"),
            ("53", "living-room-tv", "home", "10.10.10.53"),
            ("57", "Pixel-9", "guest", "10.10.30.57"),
        )
    )
    found = {
        "a": [
            (96, "started", {}),
            (95.9, "active", {"why": "started"}),
            (90, "device-new", phone),
            (89, "device-new", tv),
            (70, "device-gone", phone),
            (61, "device-back", phone),
            (50, "updated", {"count": 3, "names": ["nginx", "openssl", "unbound"]}),
            (30, "internet-down", {"route": True}),
            (29.8, "internet-back", {"seconds": 720}),
            (20, "started", {"off": 95}),
            (6, "active", {"why": "asked", "by": "admin"}),
            (3, "device-new", pixel),
        ],
        "b": [
            (94, "started", {}),
            (27, "updated", {"count": 1, "names": ["chrony"]}),
            (20 + 101 / 3600, "silent", {}),
            (20 + 97.5 / 3600, "active", {"why": "silent"}),  # 3.5 s later, as measured in the lab
            (20, "answers", {"seconds": 101}),
            (9, "fault", {"what": "dns"}),
            (8.9, "fixed", {"what": "dns", "seconds": 340}),
        ],
    }
    for router, events in found.items():
        log = timeline.Log(folder / f"{router}.jsonl")
        for hours, kind, details in events:
            at = timeline.ms(now - hours * 3600)
            log.add({"n": max(at, log.newest + 1), "at": at, "kind": kind, **details})


def beat(routers, now):
    for name, r in routers.items():
        if r.pending() and r.lapsed(r.pending()):
            r.lapse()
        state = {
            "router": name,
            "role": ACTIVE if name == "a" else IDLE,
            "failed": [],
            "internet": name == "a",
            "route": name == "a",
            "program": release.current(),
            "container": {"a": 102, "b": 103}[name],
        }
        state |= {"connections": 212, "copied": 209, "leases": "hot-standby", "settings": r.version(), "at": now}
        state |= {"blocked": blocked.identity(blocked.saved(r.kept, r.running, now))}
        state |= {"unconfirmed": r.pending() is not None, "prefixes": {}, "tried": None}
        state |= {"sending": {"problem": None, "said": "", "since": now - 7200, "sent": now - 40}, "knows": LATER}
        (r.running / "role").write_text(state["role"])
        (r.running / "status.json").write_text(json.dumps(state))
        (routers["b" if name == "a" else "a"].running / "partner.json").write_text(json.dumps(state))


def traffic(now):
    random.seed(7)
    points = {}
    for name, step, count in (("fine", metrics.FINE, 50), ("coarse", metrics.COARSE, 120)):
        last = int(now // step) * step - step
        points[name] = []
        for t in range(last - step * (count - 1), last + 1, step):
            wave = 1 + math.sin(t / step / 7) + random.random() * 0.4  # noqa: S311
            down, up = min(90000 * wave**2, LIMITS[0]), min(4000 * wave, LIMITS[1])
            points[name].append(
                [t, round(down, 1), round(up, 1), round(9 + 3 * wave, 1), 0 if t // step % 17 else 16.7]
                + [round(5 * down / LIMITS[0], 1), round(5 * up / LIMITS[1], 1)]
                + [0.3 if down == LIMITS[0] else 0, 0.2 if up == LIMITS[1] else 0]
                # the tins: Bulk, Best Effort, Video, Voice
                + [round(up * share, 1) for share in (0.05, 0.75, 0.15, 0.05)]
                + [round(most * up / LIMITS[1], 1) for most in (9, 6, 1.5, 0.4)]
                + [0, 0.3 if up == LIMITS[1] else 0, 0, 0]
            )
    return points


def addresses(now):
    """What seen.py knows: devices with IPv6, and a camera with a static address"""
    prefixes = ("fd12:3456:789a:a:", "2001:db8:5e:a:")  # the network's own, and one from the provider
    six = {"50": (":50",), "52": ("1c8e:44ff:fe10:9a3b", "a9f1:27c3:60d8:b412"), "53": ("2c4b:9dff:fe31:77c0",)}
    found = {f"02:00:00:00:00:{n}": {"home": {}} for n in (*six, "59")}
    for n, ends in six.items():
        for i, end in enumerate(ends):
            for prefix in prefixes:
                found[f"02:00:00:00:00:{n}"]["home"][prefix + end] = now - 120 - 5400 * i
    found["02:00:00:00:00:59"]["home"]["10.10.10.59"] = now - 600
    return found


def leases():
    now = int(time.time())
    return [
        {
            "hw-address": f"02:00:00:00:00:{n}",
            "client-id": f"01:02:00:00:00:00:{n}",
            "ip-address": f"10.10.{ {1: 10, 20: 21, 300: 30}[vlan] }.{n}",
            "hostname": name,
            "subnet-id": {1: 4095}.get(vlan, vlan),
            "cltt": now - 600 * i,
            "valid-lft": 14400,
            "state": 0,
        }
        for i, (name, n, vlan) in enumerate(DEVICES)
    ]


def kea(command):
    return {"result": 0, "arguments": {"leases": leases()}}


def main():
    logging.getLogger("waitress.queue").setLevel(logging.ERROR)  # a page asks for several files at once
    signal.signal(signal.SIGTERM, lambda *_: sys.exit())  # so that the folder is removed then too
    with tempfile.TemporaryDirectory(prefix="routemox-example-") as folder:
        routers = make(Path(folder))
        Applier.wait = SLOW
        control.health.kea = kea
        service = control.Control("a", routers["a"])
        alerts.deliver = lambda *_, **__: []  # nothing leaves this computer

        stop = threading.Event()

        def forever():
            while not stop.is_set():
                now = time.time()
                beat(routers, now)
                (routers["a"].running / "metrics.json").write_text(json.dumps(traffic(now)))
                stop.wait(BEAT)

        beats = threading.Thread(target=forever, daemon=True)
        beats.start()
        address = f"http://127.0.0.1:{PORT}"
        print(f"Open {address}", "Name: admin, or viewer, who may only look", f"Password: {PASSWORD}", sep="\n")
        print(
            json.dumps({"address": address, "name": "admin", "password": PASSWORD}), flush=True
        )  # for webtest/browser.mjs
        try:
            waitress.serve(web.make(service.answer), host="127.0.0.1", port=PORT)
        finally:  # it writes into the folder that is about to go
            stop.set()
            beats.join()


if __name__ == "__main__":
    main()
