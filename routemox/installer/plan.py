"""Work out what the install script would do: check the answers against the hosts, then list every command.

Nothing here runs a command. The list is what --dry-run prints and what is run after the yes.
"""

import functools
import hashlib
import io
import ipaddress
import json
import re
import shlex
import subprocess
import tarfile
import tempfile
from dataclasses import dataclass, replace
from pathlib import Path

from routemox import accounts, settings
from routemox.generate.common import INSIDE, SYNC, WAN
from routemox.installer.facts import MODULES, OPTIONAL_MODULES
from routemox.link import FOLDER
from routemox.machine import COMMAND, NOTE, NUMBER

SETUPS = {  # number: (routers, hosts, needs a VLAN for the modem)
    1: (1, 1, False),
    2: (2, 1, False),
    3: (2, 2, False),
    4: (2, 2, True),
}
OLDEST_PROXMOX = 9
CORES, MEMORY_MB, DISK_GB = 2, 1024, 4
TAG = "routemox"
PROGRAM = "/opt/routemox"
RESTART_SECONDS = 10  # a router on its own is away this long when it restarts (docs/reference/measurements.md)
# One of a pair, while the other one is off ("A lost router" in docs/reference/measurements.md)
WITHOUT_OTHER_SECONDS = 17
DOWNLOADS = "setup"  # a fourth card, only while packages are installed
# First up and last down on its host (pct(1), --startup). Proxmox does not wait until the router works. It would with
# `up=`, but then every guest starts later
FIRST = ("--startup", "order=1")
CARDS = {WAN: "net0", INSIDE: "net1", SYNC: "net2", DOWNLOADS: "net3"}
SYSCTL = "/usr/lib/systemd/systemd-sysctl"  # applies the files in /etc/sysctl.d, as at boot
SOURCE = Path(__file__).resolve().parents[2]


@dataclass(frozen=True)
class Plug:
    """Where a card goes: a bridge, and a VLAN number or None."""

    bridge: str
    vlan: int | None = None


@dataclass(frozen=True)
class Place:
    """One router's container."""

    router: str
    host: str
    container: int
    storage: str
    wan: Plug
    inside: Plug
    downloads: Plug
    sync: Plug | None = None  # None for a router on its own


@dataclass(frozen=True)
class Answers:
    setup: int
    places: tuple  # of Place, router a first
    site: dict  # the settings file, as plain dictionaries
    existing: tuple = ()  # routers already there, which only get the new settings
    seen: str = ""  # the settings these answers were made from: the SHA-256 of what `routemox settings` said
    changed: bool = False  # these answers changed them
    start_with_host: bool = True
    link: tuple = ()  # the key both routers share, private and public part


@dataclass(frozen=True)
class Problem:
    where: str
    code: str
    detail: str = ""
    stops: bool = True


@dataclass(frozen=True)
class Step:
    host: str
    title: str
    command: tuple
    stdin: bytes | None = None
    lane: str = ""  # steps next to each other in different lanes do not depend on each other and run together
    whole: bool = False  # must not be left half done, so Ctrl+C waits for its end


def new_link():
    """A key for the link between the routers. Made on the host, because both routers need the same one."""
    with tempfile.TemporaryDirectory(prefix="routemox-") as folder:
        key = Path(folder) / "key"
        subprocess.run(  # noqa: S603
            ("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "routemox", "-f", str(key)), check=True
        )
        return key.read_bytes(), key.with_name("key.pub").read_bytes()


def from_json(text):
    """Answers from a file, for installing without questions."""
    raw = json.loads(text)

    def place(p):
        cards = {k: Plug(**p[k]) for k in ("wan", "inside", "downloads", "sync") if p.get(k)}
        return Place(**{**p, "sync": None, **cards})

    places = tuple(place(p) for p in raw["places"])
    return Answers(raw["setup"], places, raw["site"], start_with_host=raw.get("start_with_host", True))


# ---- checks


def card(text):
    return dict(part.split("=", 1) for part in text.split(",") if "=" in part)


def plug(text):
    c = card(text)
    return Plug(c.get("bridge", ""), int(c["tag"]) if "tag" in c else None)


def ours(guest):
    """A container this script made. Other people's containers may have the same tag."""
    named = (card(guest["cards"].get(CARDS[name], "")).get("name") == name for name in (WAN, INSIDE))
    return guest["kind"] == "container" and TAG in guest["tags"] and all(named)


def card_of_host(f, at):
    """The host's own card where this plug goes, or None. A VLAN of a bridge reaches the host only if the host has a
    card for that VLAN."""
    return at.bridge if at.vlan is None else f["vlan_cards"].get(f"{at.bridge}.{at.vlan}")


def addresses_of_guests(facts):
    """{address: the container that has it by its configuration}"""
    return {
        card(text).get("ip", "").split("/")[0]: f"{g['id']} {g['name']}"
        for f in facts.values()
        for g in f["guests"]
        if not ours(g)
        for text in g["cards"].values()
    }


def in_use(site, facts):
    """Addresses the inside networks need and something else has. A host stops the installation, because it could
    become unreachable. A guest may be the existing router, which is turned off before connecting."""
    hosts = {a: node for f in facts.values() for node, a in f["cluster"].items()}
    hosts |= {a: f["node"] for f in facts.values() for own in f["addresses"].values() for a in own}
    guests, out = addresses_of_guests(facts), []
    for n in site.networks.values():
        where, (first, last) = f"networks.{n.name}", n.pool
        for a in map(str, (n.gateway, *map(n.router, settings.ROUTERS))):
            if a in hosts:
                out.append(Problem(where, "host-has-router-address", f"{a} {hosts[a]}"))
            if a in guests:
                out.append(Problem(where, "guest-has-router-address", f"{a} {guests[a]}", stops=False))
        for a, node in hosts.items():
            if ":" not in a and first <= ipaddress.IPv4Address(a) <= last:
                out.append(Problem(where, "host-in-range", f"{a} {node}", stops=False))
    return out


def cut_off(site, facts):
    """Hosts that lose internet access once the existing router is off: Routemox will not be where they look for it."""
    out = []
    for host, now in ((host, f["way_out"]) for host, f in facts.items() if f["way_out"]):

        def note(code, detail, host=host):
            out.append(Problem(host, code, str(detail), stops=False))

        network = now["network"] and ipaddress.IPv4Network(now["network"])
        ours = next((n for n in site.networks.values() if network and n.subnet.overlaps(network)), None)
        if ours is None:
            note("other-network", network or f"the network of {now['gateway']}")
        elif now["gateway"] != str(ours.gateway):
            note("other-gateway", f"{now['gateway']}, but Routemox's will be {ours.gateway}")
        if ours and now["vlan"] != ours.vlan:
            host_has, network_has = (f"VLAN {vlan}" if vlan else "no VLAN" for vlan in (now["vlan"], ours.vlan))
            note("other-vlan", f"this host uses {host_has}, but the network {ours.name} uses {network_has}")
    return out


def without_quorum(facts, stops=True):
    """Hosts that would turn a router off and could not start it again."""
    return [Problem(host, "no-quorum", stops=stops) for host, f in facts.items() if not f.get("quorum", True)]


def problems(answers, facts):
    """facts: {host: what facts.py found there}"""
    found = []

    def bad(where, code, detail="", stops=True):
        found.append(Problem(where, code, str(detail), stops))

    routers, hosts, modem_vlan = SETUPS[answers.setup]
    used = {p.host for p in answers.places}
    if len(answers.places) != routers or [p.router for p in answers.places] != list(settings.ROUTERS[:routers]):
        bad("routers", "wrong-number", routers)
    if len(used) != hosts:
        bad("hosts", "wrong-number", hosts)
    if modem_vlan and not any(p.wan.vlan for p in answers.places):
        bad("wan", "vlan-missing")
    try:
        site = settings.check(answers.site)
        if len(site.routers) != routers:
            bad("routers", "settings-differ", len(site.routers))
        networks = {n.vlan for n in site.networks.values()}
        found += in_use(site, facts) + cut_off(site, facts)
    except settings.SettingsError as error:
        found += [Problem(p.where, p.code, p.detail) for p in error.problems]
        networks = set()
    if len({p.container for p in answers.places}) != len(answers.places):
        bad("container", "repeated")
    found += without_quorum({host: facts[host] for host in sorted(used)})

    for host in sorted(used):
        f = facts[host]
        if not f["root"]:
            bad(host, "not-root")
        if f["proxmox"] < OLDEST_PROXMOX:
            bad(host, "proxmox-too-old", OLDEST_PROXMOX)
        if f["missing_modules"]:
            bad(host, "missing-modules", ", ".join(f["missing_modules"]))
        if missing := f.get("missing_optional_modules"):
            bad(host, "missing-optional-modules", ", ".join(missing), stops=False)
        new = [p for p in answers.places if p.host == host and p.router not in answers.existing]
        if new and template(f) is None:
            bad(host, "no-template")
        if f["memory_mb"] < MEMORY_MB * len(new):
            bad(host, "little-memory", f["memory_mb"], stops=False)

    for p in answers.places:
        f = facts[p.host]
        where = f"router {p.router}"
        new = p.router not in answers.existing
        if new:
            storage = f["storages"].get(p.storage)
            if not storage or not storage["active"]:
                bad(where, "no-such-storage", p.storage)
            elif storage["free_gb"] < DISK_GB:
                bad(where, "storage-full", p.storage)
            there = [g for g in f["guests"] if g["id"] == p.container]
            if there:
                found += unfinished(filter(ours, there)) or [Problem(where, "container-exists", str(p.container))]
        if routers == 2 and p.sync is None:
            bad(where, "no-link-between-routers")
        for host, g in others(answers, facts):
            if host == p.host and p.sync and p.sync == plug(g["cards"].get(CARDS[SYNC], "")):
                bad(where, "link-in-use", g["id"])
        for name, at in (("wan", p.wan), ("inside", p.inside), ("sync", p.sync), ("downloads", p.downloads)):
            if at is None or (name == "downloads" and not new):
                continue
            bridge = f["bridges"].get(at.bridge)
            if bridge is None:
                bad(f"{where} {name}", "no-such-bridge", at.bridge)
            elif at.vlan is not None and not bridge["vlan_aware"]:
                bad(f"{where} {name}", "bridge-without-vlans", at.bridge)
        # the internet, the link between the routers and the inside networks must be apart from each other
        apart = [p.wan, *([p.sync] if p.sync else [])]
        if p.wan.bridge == p.inside.bridge and p.wan.vlan is None:
            apart_from_it = {b: x for b, x in f["bridges"].items() if b != p.inside.bridge and not x["addresses"]}
            ports = f.get("free_cards", [])
            # one without a port is for the sync link, or for a network card that Proxmox does not see
            unused = [b for b, x in apart_from_it.items() if x["ports"]] or ([] if ports else list(apart_from_it))
            code = "other-wan-bridge" if unused else "make-wan-bridge" if ports else "no-port-for-wan"
            bad(where, code, ", ".join(unused or ports), stops=False)
        for i, at in enumerate(apart):
            if at in apart[:i] or (at.bridge == p.inside.bridge and (at.vlan is None or at.vlan in networks)):
                bad(where, "not-separate", at.bridge)
            if at.vlan == 1:  # where a bridge puts everything without a VLAN number
                bad(where, "vlan-is-untagged", at.bridge)
        if p.wan.vlan != answers.places[0].wan.vlan:
            same = p.wan.bridge == answers.places[0].wan.bridge and p.host == answers.places[0].host
            bad(where, "other-modem", stops=same)  # on another host, a switch may take the VLAN off
        if p.sync and answers.places[0].sync and p.sync.vlan != answers.places[0].sync.vlan:
            bad(where, "other-link", stops=False)
        if p.sync and p.sync.vlan is not None and p.sync.bridge == p.wan.bridge and p.wan.vlan is None:
            bad(where, "not-separate", p.sync.bridge)  # that whole bridge goes to the modem
        lan = f["bridges"].get(p.inside.bridge)
        if new and lan and not lan["vlan_aware"]:
            bad(f"{where} inside", "one-network-only", p.inside.bridge, stops=False)
        if p.inside.vlan is not None:
            bad(f"{where} inside", "must-carry-all-vlans")
        bridge = f["bridges"].get(p.wan.bridge)
        if bridge:
            mine = card_of_host(f, p.wan)
            if f["addresses"].get(mine):
                bad(where, "host-on-internet", mine)  # the host itself would be outside the firewall
            if not any(bridge["ports"].values()):
                bad(where, "internet-port-without-link", p.wan.bridge, stops=False)
        for g in f["guests"]:
            on_it = [c for c in g["cards"].values() if plug(c) == p.wan]
            if g["node"] == f["node"] and on_it and TAG not in g["tags"]:
                bad(where, "also-on-internet", f"{g['id']} {g['name']}", stops=False)
    return found


def template(f):
    """The newest Debian 13 template: one that is already here, or else one to download."""

    def version(name):
        return [int(n) for n in re.findall(r"\d+", name.rsplit("standard_", 1)[-1].split("_amd64")[0])]

    if f["templates"]["here"]:
        return max(f["templates"]["here"], key=version)
    if f["templates"]["offered"] and f["templates"]["places"]:
        return f"{f['templates']['places'][0]}:vztmpl/{max(f['templates']['offered'], key=version)}"
    return None


# ---- the commands


def net(name, at, **more):
    parts = {"name": name, "bridge": at.bridge, "type": "veth", **more}
    if at.vlan is not None:
        parts["tag"] = at.vlan
    return ",".join(f"{k}={v}" for k, v in parts.items())


def inside_container(place, title, *command, stdin=None):
    return Step(
        place.host, f"Router {place.router}: {title}", ("pct", "exec", str(place.container), "--", *command), stdin
    )


def on_host(place, title, *command, stdin=None):
    return Step(place.host, f"Router {place.router}: {title}", command, stdin)


def no_ipv6_file(name):
    return f"/etc/sysctl.d/60-routemox-{name}.conf"


def no_ipv6(host, name):
    """The host gives itself an IPv6 address when any router announces a network (kernel ip-sysctl, accept_ra). On the
    internet side, that puts the host outside the firewall. udev applies this file again whenever the card appears
    (systemd's 99-systemd.rules), so it holds after a restart. The bridge still passes on the guests' IPv6."""
    path = shlex.quote(no_ipv6_file(name))
    text = f"net/ipv6/conf/{name}/disable_ipv6 = 1\n".encode()
    return [
        Step(host, f"No IPv6 for the host itself on {name}, at boot", ("sh", "-c", f"cat >{path}"), text),
        Step(host, f"No IPv6 for the host itself on {name}, now", (SYSCTL, f"--prefix=/net/ipv6/conf/{name}")),
    ]


def internet_cards(plugs, facts):
    """The hosts' own cards on the internet side, once each: [(host, card)]. plugs: [(host, plug)]"""
    return list(dict.fromkeys((host, c) for host, at in plugs if (c := card_of_host(facts[host], at))))


def created(answers, done):
    """The routers whose container this run made. One that was there before is not ours to remove."""
    made = {(s.host, s.command[2]) for s in done if s.command[:2] == ("pct", "create")}
    return [p for p in answers.places if (p.host, str(p.container)) in made]


def removal(answers, facts, begun, done):
    """How to remove what `steps` made before they ended early: [(host, command)]. Nothing once the router that was
    there before has its new settings: then the new one belongs to it, and only checks were left."""
    if answers.existing and any(s.whole for s in done):
        return []
    made, out = created(answers, done), []
    for p in created(answers, begun):
        # if making it was cut off, Proxmox leaves it locked
        unlock = "" if p in made else f"pct unlock {p.container}; "
        out.append((p.host, f"{unlock}pct destroy {p.container} --force"))
    return out + [(host, f"rm -f {shlex.quote(file)}") for host, file in files_made(answers, facts)]


def files_made(answers, facts):
    """What `steps` makes on the hosts besides containers: [(host, file)]. Not on a host with a router that was there
    before, which may need them too."""
    old = {p.host for p in answers.places if p.router in answers.existing}
    cards = internet_cards([(p.host, p.wan) for p in answers.places if p.host not in old], facts)
    return [(host, no_ipv6_file(name)) for host, name in cards]


def people(p):
    """Prints something if this router has accounts for the web page."""
    return "pct", "exec", str(p.container), "--", "sh", "-c", f"[ ! -s /etc/routemox/{accounts.FILE} ] || echo yes"


def steps(answers, facts):
    new = [p for p in answers.places if p.router not in answers.existing]
    old = [p for p in answers.places if p.router in answers.existing]
    out = []
    for host in dict.fromkeys(p.host for p in new):
        chosen = template(facts[host])
        if chosen not in facts[host]["templates"]["here"]:
            storage, name = chosen.split(":vztmpl/")
            out.append(Step(host, "Debian 13 template", ("pveam", "download", storage, name)))
    for host, name in internet_cards([(p.host, p.wan) for p in answers.places], facts):
        out += no_ipv6(host, name)
    for p in new:
        outside = card_of_host(facts[p.host], p.wan)
        out += [replace(s, lane=p.router) for s in create(answers, p, template(facts[p.host]), outside)]
    # A router that is there already comes last and alone: the new one downloads through it.
    for p in old:
        out += change(answers, p)
    if len(answers.places) == 2 and not old:
        partner = str(settings.check(answers.site).sync_address("b"))
        script = f"for i in $(seq 30); do ping -c1 -W1 {partner} >/dev/null && exit 0; sleep 1; done; exit 1"
        out.append(inside_container(answers.places[0], "reach the other router", "sh", "-c", script))
    return out


def internet_mac(site):
    """Of the only connection there is."""
    (connection,) = site["connections"].values()
    return connection["mac"]


def at_start(outside):
    """Lines for the container's own file in /etc/pve/lxc. That file moves with the container. So whatever a host has to
    do for a router happens on every host that starts it (lxc.container.conf(5), "Container hooks").

    `pre-start` runs as root on the host: a container cannot load kernel modules itself. `autodev` puts a file into the
    container's new /dev. LXC gives both the container's number as LXC_NAME. `true`: a router that lacks one of these
    is better than none.

    outside: the host's own card on the internet side, if there is one. `no_ipv6` does the same at boot."""
    before = [f"modprobe -a {' '.join((*MODULES, *OPTIONAL_MODULES))}"]
    if outside:
        before.append(f"sysctl -qw {shlex.quote(f'net/ipv6/conf/{outside}/disable_ipv6=1')}")
    number = f'echo "$LXC_NAME" >"$LXC_ROOTFS_MOUNT{NUMBER}"'
    return "".join(
        f"lxc.hook.{when}: sh -c {shlex.quote('; '.join([*what, 'true']))}\n"
        for when, what in (("pre-start", before), ("autodev", [number]))
    ).encode()


# At the end of an update, what a step says after this mark is told. See __main__.py
NO_MODULE = (
    f"{NOTE}A kernel module, for WireGuard or the firewall log, could not be added for this container. Everything "
    "else works. Run the update again when the host can write to /etc/pve."
)


def load_modules(container):
    """A shell command for the host. `at_start` of an older version knew fewer modules, so those that are missing are
    added to its line, and to no other. Again, it changes nothing. The new file is written beside the old one and then
    takes its place, as Proxmox does it: a file that is cut off would keep the router from starting. If that is not
    possible, for example because the cluster has no majority, the update goes on, and only what needs the module does
    not work."""
    file, name = f"/etc/pve/lxc/{container}.conf", "[a-z0-9_ -]*"
    ours = f"/^lxc\\.hook\\.pre-start: sh -c .modprobe -a {name}{MODULES[0]}{name};.*true.$/"
    add = " ".join(f"-e '{ours}{{' -e '/ {m}[ ;]/!s/modprobe -a {name}/& {m}/' -e '}}'" for m in OPTIONAL_MODULES)
    return f"""new={file}.tmp.$$
if sed {add} {file} >"$new" && [ -s "$new" ] && {{ cmp -s "$new" {file} || mv "$new" {file}; }}; then :
else echo "{NO_MODULE}"; fi
if [ -e "$new" ]; then rm -f "$new"; fi
true"""


def notes(router, page):
    """What Proxmox shows on the container's summary page, in Markdown. Only what stays true: nothing on the host would
    keep a role or a state right. page: the address of the web page"""
    return f"""**Routemox, router {router.upper()}.** Web page: {page}

Change the settings on the web page, and not here. `./install update` on the Proxmox host updates Routemox.

Leave Proxmox's firewall off for the network cards of this container. Routemox has its own firewall."""


def page(site):
    return f"{'https' if site.https else 'http'}://{site.way_in.gateway}"


def our_notes(text):
    """Did Routemox write this, with whatever address the page had then? Anything else belongs to somebody. Whoever
    changes the text of `notes` adds the one before here, or an update would leave it."""
    return any(re.fullmatch(re.escape(notes(r, "@")).replace("@", r"https?://[0-9.]+"), text) for r in settings.ROUTERS)


def look_after(r):
    """A command for the host, for what an older version did not set; None if there is nothing. What somebody chose
    stays. If it fails, the update goes on."""
    options = [] if r.startup else [*FIRST]
    try:
        text = notes(r.router, page(settings.check(r.site)))
    except settings.SettingsError:  # the router's version may know more
        text = r.notes
    if text != r.notes and (not r.notes or our_notes(r.notes)):
        options += ["--description", text]
    if not options:
        return None
    failed = shlex.quote(f"{NOTE}the start order or the notes of container {r.container} could not be changed.")
    return "sh", "-c", f"{shlex.join(('pct', 'set', str(r.container), *options))} || echo {failed}"


def create(answers, p, chosen, outside):
    """`wan` and `inside` start disconnected. On a network in use, a new router would otherwise claim the gateway
    address and answer DHCP next to the router that is already there. Beside a router that is in use, `sync` does too:
    that router's DHCP server may stop answering as soon as it hears the new one, which no device can reach yet (Kea
    3.0 manual, hot-standby)."""
    ct = str(p.container)
    cards = {
        WAN: net(WAN, p.wan, hwaddr=internet_mac(answers.site).upper(), ip="manual", link_down=1),
        INSIDE: net(INSIDE, p.inside, ip="manual", link_down=1),
        **({SYNC: net(SYNC, p.sync, ip="manual", **({"link_down": 1} if answers.existing else {}))} if p.sync else {}),
        DOWNLOADS: net(DOWNLOADS, p.downloads, ip="dhcp"),
    }
    wait = "for i in $(seq 60); do getent hosts deb.debian.org >/dev/null && exit 0; sleep 1; done; exit 1"
    site = settings.check(answers.site)
    return [
        on_host(
            p,
            "create the container",
            *("pct", "create", ct, chosen, "--hostname", f"routemox-{p.router}", "--tags", TAG, "--ostype", "debian"),
            *("--unprivileged", "1", "--features", "nesting=1", "--timezone", "host"),
            *("--onboot", "1" if answers.start_with_host else "0", *FIRST),
            *("--description", notes(p.router, page(site))),
            *("--cores", str(CORES), "--memory", str(MEMORY_MB), "--swap", "0", "--rootfs", f"{p.storage}:{DISK_GB}"),
            *(word for name, text in cards.items() for word in (f"--{CARDS[name]}", text)),
        ),
        on_host(
            p, "what a host does at each start", "sh", "-c", f"cat >>/etc/pve/lxc/{ct}.conf", stdin=at_start(outside)
        ),
        on_host(p, "start", "pct", "start", ct),
        inside_container(p, "wait for the internet", "sh", "-c", wait),
        inside_container(p, "copy the program and settings", "tar", "-xf", "-", "-C", "/", stdin=bundle(answers)),
        inside_container(p, "install packages", "sh", f"{PROGRAM}/routemox/installer/packages.sh"),
        inside_container(p, "set up", COMMAND, "setup", "--router", p.router),
        on_host(p, "stop", *shut_down(ct)),
        # The download card is the sign of an unfinished router, see `unfinished`. So everything that is left to do goes
        # with it in one step: from here on, the router only has to be started.
        # Proxmox writes the container's resolv.conf at every start; the router asks its own DNS server
        on_host(
            p,
            "remove the download connection, and use its own DNS",
            *("pct", "set", ct, "--delete", CARDS[DOWNLOADS]),
            *("--nameserver", "127.0.0.1", "--searchdomain", site.domain),
        ),
        on_host(p, "start again", "pct", "start", ct),
        ready(p),
    ]


def shut_down(number):
    return "pct", "shutdown", str(number), "--timeout", "60", "--forceStop", "1"


def reboot(number):
    """Shell lines. Proxmox stops the container and then starts it. If the second half fails, it is tried once more."""
    return (
        f"pct reboot {number} --timeout 60; code=$?; "
        f"if pct status {number} | grep -q stopped; then exec pct start {number}; fi; exit $code"
    )


def change(answers, p):
    """A router that is already there: give it the new settings and connect it to the new one. It restarts once."""
    ct = str(p.container)
    # Someone may have changed them on the web page meanwhile. That change must not be lost
    copy = f"""if [ "$({COMMAND} settings | sha256sum)" != "$1  -" ]; then
  echo "the settings have been changed meanwhile"; exit 1
fi
tar -xf - -C / && {COMMAND} setup --router {p.router}{" --chosen" if answers.changed else ""}"""
    # The settings and the key make it one of a pair, and nothing else tells the next command (`half_pair` in
    # update.py). So the card for the link comes before them, and the restart belongs to them.
    give = shlex.join(("pct", "exec", ct, "--", "sh", "-c", copy, "sh", answers.seen))
    settle = on_host(p, "give it the settings, and restart", "sh", "-c", f"{give} || exit; {reboot(ct)}")
    return [
        on_host(p, "link to the other router", "pct", "set", ct, f"--{CARDS[SYNC]}", net(SYNC, p.sync, ip="manual")),
        replace(settle, stdin=bundle(answers), whole=True),
        ready(p),
    ]


STEADY_SECONDS = 120  # much shorter than the trial of an update, or the router would go back while the script waits
STEADY = 8  # looks in a row, a second apart. A service that keeps crashing is started again every 2 seconds


def steady(command=COMMAND):
    return (
        f"end=$(($(date +%s) + {STEADY_SECONDS})); n=0; "
        f"while [ $(date +%s) -lt $end ]; do if {command} services; then n=$((n+1)); else n=0; fi; "
        f"[ $n -lt {STEADY} ] || exit 0; sleep 1; done; exit 1"
    )


def ready(p):
    return inside_container(p, "wait until every service runs", "sh", "-c", steady())


@functools.cache
def program():
    """Routemox itself: {path below its folder: (content, mode)}. BUILD stands for the content of all other files."""
    files = {"VERSION": ((SOURCE / "VERSION").read_bytes(), 0o644)}
    for path in sorted((SOURCE / "routemox").rglob("*")):
        if path.is_file() and "__pycache__" not in path.parts:
            files[str(path.relative_to(SOURCE))] = (path.read_bytes(), 0o644)
    for name, command in {
        "routemox": f"PYTHONPATH={PROGRAM} exec python3 -P -m routemox",
        "routemox-notify": f"PYTHONPATH={PROGRAM} exec python3 -P -m routemox changed",
        "routemox-check": f"exec python3 -I -S {PROGRAM}/routemox/health.py",
    }.items():
        files[f"sbin/{name}"] = (f'#!/bin/sh\n{command} "$@"\n'.encode(), 0o755)
    content = repr([(path, hashlib.sha256(data).hexdigest(), mode) for path, (data, mode) in sorted(files.items())])
    files["BUILD"] = (f"{hashlib.sha256(content.encode()).hexdigest()}\n".encode(), 0o644)
    return files


def build():
    return program()["BUILD"][0].decode().strip()


def folder(of=None):
    """Where a version goes, by its BUILD; without one, this version. /opt/routemox is a link to the one in use."""
    return f"{PROGRAM}-{(of or build())[:12]}"


def bundle(answers):
    """Everything copied into a container, as a tar file. Times and owners are fixed, so it is always the same."""
    files = {}
    for path, (content, mode) in program().items():
        files[f"{folder()}/{path}"] = (content, mode)
        if path.startswith("sbin/"):
            files[f"/usr/local/{path}"] = (content, mode)
    for name, content in zip(("key", "key.pub"), answers.link, strict=False):
        files[f"/{FOLDER}/{name}"] = (content, 0o600)
    files["/etc/routemox/site.yaml"] = (settings.write(settings.trim(answers.site)).encode(), 0o600)
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w") as tar:
        for path, (content, mode) in files.items():
            info = tarfile.TarInfo(path.lstrip("/"))
            info.size, info.mode = len(content), mode
            tar.addfile(info, io.BytesIO(content))
        link = tarfile.TarInfo(PROGRAM.lstrip("/"))  # last, when everything it leads to is there
        link.type, link.linkname, link.mode = tarfile.SYMTYPE, folder(), 0o777
        tar.addfile(link)
    return data.getvalue()


# ---- connecting


def routers(facts, only=()):
    """Routemox's own containers: [(host, guest)]. `only`: container numbers, if there are several pairs."""
    found = []
    for host, f in facts.items():
        for g in f["guests"]:
            if ours(g) and g["node"] == f["node"] and (not only or g["id"] in only):
                found.append((host, g))
    return found


def filtered(facts, only=()):
    """Routers with a network card that Proxmox's own firewall filters, once it is on for the datacenter and for the
    container. It would drop packets from the gateway's virtual MAC address, IPv6 announcements, and everything that
    it does not know (Proxmox VE Administration Guide, "Firewall": `macfilter`, `radv`, `policy_in`)."""
    return [
        Problem(g["name"], "proxmox-firewall", ", ".join(on), stops=False)
        for _, g in routers(facts, only)
        if (on := [c.get("name", "") for c in map(card, g["cards"].values()) if c.get("firewall") == "1"])
    ]


def others(answers, facts):
    """Routemox's containers that these answers do not mention: [(host, guest)]"""
    known = {(p.host, p.container) for p in answers.places if p.router in answers.existing}
    return [(host, g) for host, g in routers(facts) if (host, g["id"]) not in known]


def unfinished(guests):
    """Routers whose installation was cut off. They cannot be finished, only made again."""
    half = [g for g in guests if card(g["cards"].get(CARDS[DOWNLOADS], "")).get("name") == DOWNLOADS]
    return [Problem(g["name"], "unfinished", f"on {g['node']}: pct destroy {g['id']} --force") for g in half]


def before_second(letter, site):
    """Why another router may not be added next to this container, or None. letter: which router it says it is, or None
    if it does not answer."""
    if letter is None:
        return Problem("router", "not-running")
    # A router that is gone may be made again; one that is only out of sight must not.
    pair = (site.get("routers") or settings.DEFAULTS["routers"]) == 2
    return Problem("router", "pair-already", stops=False) if pair else None


def before_connecting(facts, letters, only=()):
    """letters: {container: which router it says it is, or None if it does not answer}"""
    found = routers(facts, only)
    out = [Problem(g["name"], "not-running") for _, g in found if letters[g["id"]] is None]
    told = [letter for letter in letters.values() if letter]
    if len(set(told)) < len(told):  # a copy of the container looks exactly like the real one
        out.append(Problem("routers", "same-router", told[0]))
    for host, g in found:
        mine = card_of_host(facts[host], plug(g["cards"][CARDS[WAN]]))
        if facts[host]["addresses"].get(mine):
            out.append(Problem(host, "host-on-internet", mine))
    return out + one_missing(facts, only)


def one_missing(facts, only=(), code="other-not-found"):
    """This router is one of a pair, and the other one was not found."""
    found = routers(facts, only)
    alone = not only and len(found) == 1 and CARDS[SYNC] in found[0][1]["cards"]
    return [Problem("routers", code, stops=False)] if alone else []


def in_use_already(facts, only=()):
    """One of our routers is connected, so the router that was there before is off."""
    return any("link_down" not in card(g["cards"][CARDS[INSIDE]]) for _, g in routers(facts, only))


def keep_leases(facts, found, only=()):
    """While the routers are still disconnected, or a device could ask them first. found: {address: MAC address}"""
    given, steps = json.dumps([[mac, address] for address, mac in found.items()]).encode(), []
    for host, g in routers(facts, only) if found else ():
        else_ = shlex.quote(f"{NOTE}some devices may get other addresses")
        command = ("pct", "exec", str(g["id"]), "--", "sh", "-c", f"{COMMAND} keep-leases || echo {else_}")
        steps.append(Step(host, f"{g['name']}: devices keep their addresses", command, given))
    return steps


def switch(facts, connected, only=()):
    """Connect or disconnect `wan` and `inside`, and `sync` with them, see `create`. A router is off while it is
    connected, because Kea only listens on cards that were up when it started. So nothing is missing if the power fails
    in between: either its cards are still disconnected, or the next start is the one it needs."""
    out = []
    for host, g in routers(facts, only):
        changes = []
        for name in (WAN, INSIDE, SYNC):
            if CARDS[name] not in g["cards"]:
                continue  # a router on its own
            parts = card(g["cards"][CARDS[name]])
            if (parts.get("link_down") == "1") == connected:
                parts.pop("link_down", None)
                if not connected:
                    parts["link_down"] = "1"
                changes += [f"--{CARDS[name]}", ",".join(f"{k}={v}" for k, v in parts.items())]
        if changes:
            title = f"{g['name']}: {'connect' if connected else 'disconnect'}"
            if connected:
                for at in internet_cards([(host, plug(g["cards"][CARDS[WAN]]))], facts):
                    out += no_ipv6(*at)
            command = ("pct", "set", str(g["id"]), *changes)
            if connected:
                off, on = shlex.join(shut_down(g["id"])), f"pct start {g['id']}"
                command = ("sh", "-c", f"{off} || exit; {shlex.join(command)}; code=$?; {on} && exit $code")
            out.append(Step(host, title, command, whole=connected))
    return out
