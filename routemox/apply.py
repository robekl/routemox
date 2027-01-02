"""Put changed settings into effect on a running router, without a restart.

`steps` decides what to do from the generated files before and after; `apply` does it. Only services whose files changed
are touched. Measured in the lab: none of these reloads interrupts traffic on the active router, adding and removing a
VLAN included.
"""

import contextlib
import re
import time
from pathlib import Path

from routemox import attackers, blocked, firewall_log, generate, health, logs, mdns, setup
from routemox.generate import dns, failover, firewall, tailscale, wireguard
from routemox.generate.common import WAN, WAN_IFB
from routemox.handover import ACTIVE, IDLE
from routemox.machine import read_json, run, write
from routemox.settings import SettingsError, load

NETWORK = "/etc/systemd/network/"
FIREWALL = "/etc/routemox/firewall.nft", firewall.LOG_FILE, "/etc/nftables.conf"
UNITS = "/etc/systemd/system/"
RADVD = "/etc/radvd.conf"
# What a program that refuses its file must not be asked to do: words in the commands that would load it.
TESTED = {
    "unbound-checkconf": ("unbound",),
    "nft": ("nft --file", "load-log"),
    "nginx": ("reload nginx",),
    "kea-dhcp4": ("reload-dhcp", "restart-dhcp"),
    "keepalived": ("reload keepalived", "stay-active"),
}
LOAD_SECONDS = 60  # two commands, and `run` waits up to 30 for each
STEADY_SECONDS = 2
STAY_SECONDS = 2
SETTLE_SECONDS = 25  # the DHCP servers need about 9 to be in step again after a reload


def made(files):
    """Names of the network cards these files make: one for each VLAN, and one for shaping."""
    return {re.search(r"^Name=(.+)$", text, re.M)[1] for path, text in files.items() if path.endswith(".netdev")}


def gateways(site):
    """What keepalived looks after: every gateway card, one for each address family, with its VRRP number."""
    return {(card, n.vrrp_id) for n in site.networks.values() for card in n.interfaces[1:]}


def steps(old, new, was, now, active, router):
    """Commands, in order. old, new: generated files. was, now: the settings they came from.

    A TEST asks a program whether it accepts its new file, and everything stops if not. An ACTION is done here."""
    changed = {p for p in {*old, *new} if old.get(p) != new.get(p)}

    def touched(*starts):
        return any(p.startswith(starts) for p in changed)

    on_before, on_now = (set(setup.services(s)[0]) for s in (was, now))
    # without old files, nobody knows what was on
    away = not now.tailscale.enabled and (was.tailscale.enabled or not old)
    if away:
        on_before.discard(tailscale.SERVICE)  # below, in its own way
    out = []
    if touched("/etc/unbound/"):
        out.append(("TEST", "unbound-checkconf"))
    if touched(*FIREWALL):
        out.append(("TEST", "nft", "--check", "--file", "/etc/nftables.conf"))
    if touched("/etc/nginx/"):
        out.append(("TEST", "nginx", "-t"))

    # while its stop script and rules are still there
    if active and was.port_mapping.enabled and not now.port_mapping.enabled:
        out.append(("systemctl", "stop", "miniupnpd"))
    if active and was.vpn and not now.vpn:
        out.append(("systemctl", "stop", wireguard.SERVICE))
    if active and was.ipv6_networks and not now.ipv6_networks:
        out.append(("systemctl", "stop", "radvd"))
    if on_before - on_now:
        out.append(("systemctl", "disable", "--now", *sorted(on_before - on_now)))
    if was.logs and not now.logs:
        out.append(("ACTION", "forget-logs"))  # turned on again, it starts with what happens then
    if touched("/etc/sysctl.d/"):
        out.append(("sysctl", "-e", "-q", "-p", "/etc/sysctl.d/60-routemox.conf"))
    if touched(*FIREWALL):
        # the new table has empty sets, and what the firewall noted in the old ones would be lost
        out += [("ACTION", "note-attackers"), ("nft", "--file", "/etc/nftables.conf"), ("ACTION", "load-attackers")]
        if now.firewall_log:
            # Whoever turns it on wants to know if it does not work. For every other change, that is no reason to stop
            out.append(("ACTION", "load-log") if was.firewall_log else ("nft", "--file", firewall.LOG_FILE))
        out.append(("ACTION", "load-blocked"))
        moved = firewall.moved(was, now, router)
        out += [("nft", moved)] if moved else []
    elif was.attackers != now.attackers:
        out.append(("ACTION", "load-attackers"))  # one list less, or another link, can leave the rules as they are
    # New networks first, then keepalived, then remove the old ones: keepalived gives up every gateway address when a
    # card it uses disappears.
    if touched(NETWORK):
        out += [("networkctl", "reload"), ("ACTION", "wait-for-networks")]
    # these two refuse a file that names a card that is not there
    if touched("/etc/kea/"):
        out.append(("TEST", "kea-dhcp4", "-T", "/etc/kea/kea-dhcp4.conf"))
    if touched("/etc/keepalived/"):
        out.append(("TEST", "keepalived", "--config-test", "--use-file", "/etc/keepalived/keepalived.conf"))
        # With a new network in it, keepalived makes the whole group idle and listens for almost 4 seconds, in which the
        # other router takes over (measured). A new VRRP number makes a network a new one too. Loaded with the highest
        # priority first, it stays active.
        new_ones = gateways(now) - gateways(was)
        out += [("ACTION", "stay-active")] if active and now.pair and new_ones else []
        out.append(("systemctl", "reload", "keepalived"))
    out.append(("ACTION", "remove-old-files"))
    if away:  # now that the file is gone without which the daemon does not start
        out.append(("ACTION", "stop-tailscale"))
    if touched(UNITS):
        out.append(("systemctl", "daemon-reload"))
    gone = sorted(made(old) - made(new))
    if gone:
        out += [("networkctl", "reload"), *(("ip", "link", "delete", name) for name in gone)]
    if on_now - on_before:
        out.append(("systemctl", "enable", "--now", *sorted(on_now - on_before)))

    if active and f"{NETWORK}10-wan.network" in changed:
        # a new MAC or a different way of asking for addresses: start over on the internet side
        out += [("networkctl", "down", WAN), ("networkctl", "up", WAN)]
    if touched("/etc/routemox/shaping.tc"):
        if now.wan.shaping.enabled:
            out += [("tc", "-batch", "/etc/routemox/shaping.tc")] if active else []
        else:
            out += [("ACTION", "stop-shaping")]
    if touched("/etc/conntrackd/") and now.pair:
        # it starts empty: the idle router asks for the other one's connections, the active one sends its own
        out += [("systemctl", "restart", "conntrackd"), ("conntrackd", "-B" if active else "-n")]
    if touched("/etc/unbound/"):
        listen = [[x for x in f.get("/etc/unbound/unbound.conf.d/routemox.conf", "").splitlines() if "interface:" in x]
                  for f in (old, new)]  # fmt: skip
        zones = [name for file, name in dns.ZONES.items() if file in changed]
        less = was.blocking.enabled and not now.blocking.enabled
        if listen[0] != listen[1] or less:
            # It cannot open port 53 on new addresses after giving up root (measured). And after a reload without the
            # blacklist, it keeps the memory of the list: 103 MB, but 14 MB after a restart (measured, 1.26.3).
            out.append(("systemctl", "restart", "unbound"))
        elif touched("/etc/unbound/unbound.conf.d/"):
            # "start" does nothing if it runs. It would not after a restart that failed, and this may be the way back.
            out += [("systemctl", "start", "unbound"), ("unbound-control", "reload_keep_cache")]
        else:  # only these small files, and not the long blacklist, which takes a second
            out += [("unbound-control", "auth_zone_reload", name) for name in zones]
    if touched("/etc/kea/"):
        # Its manual says that a reload looks for new cards, but Kea 3.0.3 then refuses the file: "not present in the
        # system" (measured). A restart takes no longer: either way it first gets in step with the other router.
        same = {n.interface for n in was.networks.values()} == {n.interface for n in now.networks.values()}
        out.append(("ACTION", "reload-dhcp" if same else "restart-dhcp"))
    if touched("/etc/chrony/"):
        out.append(("systemctl", "restart", "chrony"))
    if touched(str(mdns.CONFIG)) and was.mdns.enabled and now.mdns.enabled:
        out.append(("systemctl", "restart", "routemox-mdns"))
    if touched(str(firewall_log.CONFIG)) and was.firewall_log and now.firewall_log:
        out.append(("systemctl", "restart", firewall_log.UNIT))
    if touched(str(logs.CONFIG)) and was.logs and now.logs:
        out.append(("systemctl", "restart", logs.UNIT))
    if touched("/etc/nginx/"):
        out.append(("systemctl", "reload", "nginx"))
    if touched("/etc/postfix/") and now.email and was.email:
        out.append(("systemctl", "reload", "postfix"))
    if touched(f"{UNITS}routemox-ssh.socket") and was.ssh_keys and now.ssh_keys:
        out.append(("systemctl", "restart", "routemox-ssh.socket"))  # open sessions go on: each has its own service
    if touched(tailscale.SERVED) and was.tailscale.enabled and now.tailscale.enabled:
        out.append(("systemctl", "restart", "--no-block", tailscale.SERVICE))
    if active and now.vpn and touched(wireguard.FILE):
        # devices that stay notice nothing. Without the kernel's module it fails, and everything else works
        out.append(("systemctl", "reload-or-restart", "--no-block", wireguard.SERVICE))
    if active and now.port_mapping.enabled and touched("/etc/routemox/miniupnpd.conf", "/etc/routemox/mapping-"):
        out.append(("systemctl", "restart", "miniupnpd"))
    return out


class Applier:
    """root and run are replaced in tests."""

    def __init__(self, router, root=Path("/"), run=run):
        self.router, self.root, self.run = router, root, run
        self.noted = []  # see `attackers.memory`

    def apply(self, before, after, extra=(), carry_on=False):
        """before, after: settings texts. extra: names of private files that changed. Returns what failed.

        The settings file comes last. If the power fails before that, the old one is still there, and all of this is
        done again. carry_on: do every step even if a program refuses its file. For going back, when stopping halfway
        would be worse."""
        now = load(after)
        try:
            was = load(before)
        except SettingsError:  # not understood any more, for example after an update: put everything in place again
            was = now
        old, new = {} if was is now else generate.files(was, self.router), generate.files(now, self.router)
        active = role(self.root) == ACTIVE
        # The watch service looks after radvd's file: it holds the provider's addresses too.
        only = [p for p in new if old.get(p) != new[p] and not (p == RADVD and p in old)]
        setup.write_files(new, self.root, only, keep=set(old))
        failed, leave = [], []
        for command in steps(old, new, was, now, active, self.router):
            if command[0] == "TEST":
                if self.run(*command[1:]).returncode != 0:
                    failed.append(command[1])
                    leave += TESTED[command[1]]
                    if not carry_on:
                        return failed
                continue
            if any(word in " ".join(command) for word in leave):
                continue  # it still runs with what it has; loading a file it refuses would stop it
            if command[0] == "ACTION":
                problem = self.act(command[1], new, now)
            else:
                loads = "unbound" in " ".join(command)  # with the blacklist, that can take more than a second
                with health.dns_is_loading(LOAD_SECONDS, self.root) if loads else contextlib.nullcontext():
                    done = self.run(*command)
                    if (
                        loads
                    ):  # reload_keep_cache returns at once, but the next question waits until all is read (measured)
                        self.run("unbound-control", "status")
                problem = f"{' '.join(command)}: {done.stderr.strip()}" if done.returncode else None
            if problem:
                failed.append(problem)
        if any(n.startswith("tls/") for n in extra):
            # nginx goes on with the old certificate if it cannot use the new one, and would not start again later
            if self.run("nginx", "-t").returncode != 0:
                failed.append("nginx")
            else:
                self.run("systemctl", "reload", "nginx")
        if "secrets/email-login" in extra and now.email:
            self.run("systemctl", "reload", "postfix")
        if carry_on or not failed:
            setup.write_site(after, self.root)
        return failed

    def expect(self, before, after):
        """The other router is about to use other settings, before this one does."""
        moved = firewall.moved(load(before), load(after), self.router)
        if moved:
            self.run("nft", moved)

    def act(self, action, new, now):
        if action == "wait-for-networks":
            for _ in range(100):
                missing = [n.name for n in now.networks.values() if not self.has_addresses(n)]
                if not missing:
                    return None
                time.sleep(0.1)
            return f"networks missing: {', '.join(missing)}"
        if action == "stay-active":
            file = self.root / "etc/keepalived/keepalived.conf"
            write(file, failover.keepalived(now, self.router, first=True).encode())
            self.run("systemctl", "reload", "keepalived")
            time.sleep(STAY_SECONDS)
            write(file, new["/etc/keepalived/keepalived.conf"].encode())
        if action == "note-attackers":
            self.noted = attackers.memory(self.run)
        if action == "load-attackers":
            with contextlib.suppress(OSError):  # without them, the firewall does everything else
                attackers.load(now, self.root, self.run)
            for command in self.noted:
                self.run("nft", command)
            self.noted = []
        if action == "load-blocked":
            blocked.load(
                now, self.root / "var/lib/routemox", self.root / "run/routemox", self.run
            )  # if not, live.py does
        if action == "load-log":
            self.run("nft", "--file", firewall.LOG_FILE)
        if action == "forget-logs":
            place = self.root / str(logs.PLACE).lstrip("/")
            for file in (place, place.with_name(f"{place.name}.new")):  # the second if it was ended while it wrote
                file.unlink(missing_ok=True)
        if action == "remove-old-files":
            setup.write_files(new, self.root, only=())
        if action == "stop-tailscale":
            # Whatever these say, and however long the daemon takes, is no reason to undo the change. The package may
            # not be there yet.
            self.run("systemctl", "disable", tailscale.SERVICE)
            for service in (tailscale.SERVICE, tailscale.DAEMON_SERVICE):
                self.run("systemctl", "stop", "--no-block", service)
            for file in (tailscale.SOURCES, tailscale.TROUBLE):
                (self.root / file.lstrip("/")).unlink(missing_ok=True)
        if action == "stop-shaping":
            for words in ((WAN, "root"), (WAN, "ingress"), (WAN_IFB, "root")):
                self.run("tc", "qdisc", "delete", "dev", *words)  # not there on a router that was never active
        if action in ("reload-dhcp", "restart-dhcp") and self.gave_up():
            return None  # it is stopped on purpose (see apart.py), and reads the new file when it starts
        if action == "restart-dhcp":
            return "kea" if self.run("systemctl", "restart", "kea-dhcp4-server").returncode else None
        if action == "reload-dhcp":
            try:
                if health.kea("config-reload")["result"] != 0:
                    return "kea"
            except (OSError, ValueError, KeyError):
                return "kea"
        return None

    def gave_up(self):
        """Told not to be active, and the DHCP server is stopped too. A handover alone does not stop it."""
        try:
            aside = int((self.root / failover.HOLD_FILE.lstrip("/")).read_text()) == failover.ASIDE
        except (OSError, ValueError):
            return False
        return aside and self.run("systemctl", "is-active", "--quiet", "kea-dhcp4-server").returncode != 0

    def has_addresses(self, n):
        """keepalived gives up every gateway address if a card has no usable IPv6 address yet (measured). A new one is
        "tentative" for about a second, while the kernel looks for another user of it."""
        shown = self.run("ip", "-o", "address", "show", "dev", n.interface).stdout.split()
        wanted = {f"{n.router(self.router)}/{n.subnet.prefixlen}"}
        if n.ipv6_subnet is not None:
            wanted.add(f"{n.router_ipv6(self.router)}/64")
            if not any(word.startswith("fe80:") for word in shown):
                return False
        return wanted <= set(shown) and "tentative" not in shown


def role(root=Path("/")):
    file = root / "run/routemox/role"
    return file.read_text() if file.exists() else ""


def settle(site, roles, checks=None, seconds=SETTLE_SECONDS, steady=STEADY_SECONDS):
    """Wait until everything works after a change, and keeps working for a moment. Returns what does not.

    roles: what this router may be afterward. keepalived has a third state, FAULT, in which it holds no address."""
    checks = checks or {
        "failover": lambda: role() in roles,
        "firewall": health.firewall,
        "dhcp": health.dhcp,
        "dns": lambda: health.dns(read_json(health.FACTS, {})["name"]),
        "services": lambda: not setup.not_running(site),
        # The active router comes next. Before both DHCP servers are in step, nobody would answer while it reloads.
        **({"dhcp-copy": lambda: dhcp_state() in ("hot-standby", "partner-down")} if roles == (IDLE,) else {}),
    }
    end = time.monotonic() + seconds
    good_since = None
    while True:
        failed = health.failures(checks)
        if failed:
            good_since = None
            if time.monotonic() > end:
                return failed
        elif good_since is None:
            good_since = time.monotonic()
        elif time.monotonic() - good_since >= steady:
            return []
        time.sleep(0.25)


def dhcp_state():
    pairs = health.kea("status-get")["arguments"]["high-availability"]
    return pairs[0]["ha-servers"]["local"]["state"]
