"""Install Routemox. Run it as root on a Proxmox host.

./install                  ask, show what will happen, and install after a yes
./install --dry-run        ask, then only list every command
./install connect          connect the WAN and the internal networks. It says when to turn the existing router off
./install disconnect       disconnect them again
./install update           give running routers this version, one after the other
./install back             give them back the version that they had before the last update
./install devices          list the devices in the network of this host, for --devices
"""

import argparse
import itertools
import json
import shlex
import signal
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

from routemox import settings
from routemox.generate.services import GUARD_SECONDS
from routemox.handover import PAUSE_SECONDS
from routemox.history import MISSING, differences
from routemox.installer import around, plan, update
from routemox.installer import facts as host_facts
from routemox.installer.ask import Questions, existing
from routemox.installer.run import Busy, Hosts
from routemox.machine import COMMAND

TRIAL_MINUTES = GUARD_SECONDS // 60
AGAIN_MINUTES = TRIAL_MINUTES + 5  # by then, a router whose update was cut off has gone back and restarted
WORDS = {  # what each problem means
    "wrong-number": "this setup needs exactly {}",
    "vlan-missing": "setup 4 needs a VLAN ID for the modem",
    "settings-differ": "the settings are for {} router(s)",
    "repeated": "used twice",
    "overlap": "it overlaps with {}",
    "not-root": "root is needed",
    "proxmox-too-old": "Proxmox VE {} or newer is needed",
    "missing-modules": "the kernel does not have {}",
    "missing-optional-modules": "the kernel does not have {}, so that function will not work",
    "no-template": "no Debian 13 template; run: pveam update",
    "little-memory": "only {} MB of memory is available",
    "no-such-storage": "{} is not there, or cannot hold containers",
    "storage-full": "{} is almost full",
    "container-exists": "{} is already used",
    "no-link-between-routers": "two routers need a sync link",
    "link-in-use": "the Routemox container {} already uses this bridge and VLAN for its sync link",
    "no-such-bridge": "{} does not exist",
    "bridge-without-vlans": "{} is not VLAN-aware, so it cannot have a VLAN ID",
    "not-separate": "the WAN, the sync link and the internal networks must be separate, but share {}",
    "other-wan-bridge": "the WAN needs a bridge of its own. Start again, and choose for the WAN: {}",
    "make-wan-bridge": "the WAN needs a bridge of its own. In Proxmox, under Network, make a second bridge with a free "
    "network port ({}) and without an address, press Apply Configuration, and run this again",
    "no-port-for-wan": "the WAN needs a bridge of its own, but this host has no free network port. Add one, or give "
    "the modem a VLAN of its own on a managed switch, as in setup 4",
    "must-carry-all-vlans": "it is the trunk for every internal network, so it cannot have a VLAN ID of its own",
    "one-network-only": "{} is not VLAN-aware, so it is for one network only. Turn that on in Proxmox under Network "
    "before you add another one",
    "host-on-internet": "this host has an address on {}, which would put the host itself on the internet",
    "internet-port-without-link": "{} has no network port with a cable in it",
    "host-has-router-address": "the routers need this address, but a host has it: {}. Give the host another one. If it "
    "is not the gateway's, you can also choose another one for the router",
    "guest-has-router-address": "the routers need this address: {}. If it is the router that Routemox "
    "replaces, turn it off first. Otherwise give it another one, or choose another one for the router",
    "device-has-address": "a device has this address already: {}. Give that device another one, or turn it off if you "
    "no longer need it. If it is not the gateway's address, you can also choose another one for the router",
    "existing-router-on": "something still has the gateway's address: {}. If it is your existing router, turn it off "
    "or unplug it, and run this again. If it is an access point now and gets its address automatically, plug it in "
    "again afterward. Otherwise give it another address first",
    "in-the-way": "a device has this address now: {}. Turn it off or unplug it, and run this again. Turn it on again "
    "afterward, and it gets another address, unless the address is set on the device itself",
    "no-such-file": "this file cannot be read",
    "not-a-text": "this is no text in UTF-8. Save it as text or CSV in UTF-8",
    "twice": "{} is on the list twice",
    "no-mac": "it has no MAC address, so it does not count",
    "bad-mac": "no device has this MAC address: {}",
    "outside-network": "{} is not in the first network, so this device keeps only its name",
    "router-address": "the routers need the address, so this device keeps only its name",
    "bad-address": "no device can have this address, so this device keeps only its name",
    "other-modem": "its WAN has another VLAN ID than that of the first router, but both need the same modem",
    "other-gateway": "its gateway is {}. Change it in Proxmox under Network just before you connect, or this host "
    "loses internet access",
    "other-network": "this host is in {}, which Routemox will not serve. If your existing router is its gateway, this "
    "host loses internet access. In that case, give the host an address in one of Routemox's networks",
    "other-vlan": "{}. Give both the same, or the host may lose internet access",
    "host-in-range": "a host has an address in the DHCP range, so a device could get the same: {}",
    "vlan-is-untagged": "VLAN 1 on {} is everything untagged. Use another ID",
    "not-running": "it does not answer. Start it first",
    "pair-already": "this is one of a pair, and the other router was not found from here",
    "busy": "another ./install is running for this host ({}). Wait until it has finished, or end it there",
    "half-pair": "the other router does not know this one. If this one was being added and that was cut off, remove it "
    "and start over: {}. If it belongs to another router, choose with --container",
    "other-key": "the two routers have different keys for the sync link, so they cannot work together. If you were "
    "making one of them again and that was cut off, remove it with pct destroy NUMBER --force and start over",
    "behind": "it could not use the newest settings, and the page “History” shows why. Put that right first. Otherwise "
    "the older settings would count on both routers",
    "other-link": "its sync link has another VLAN ID than that of the first router. Both must be in the same network",
    "unfinished": "its installation was cut off. Remove it and start over: {}",
    "same-router": "more than one says it is router {}. If one is a copy, say which to use with --container",
    "other-not-found": "the other router was not found. If its host is not in this cluster, add --host ADDRESS",
    "other-stays": "the other router was not found, so it stays connected and gets in the way of your existing router. "
    "If its host is not in this cluster, add --host ADDRESS",
    "other-needed": "the other router was not found, and both must run. For a host outside this cluster, add --host. "
    "If the other router is off, add --alone: then only this one changes",
    "one-silent": "it does not answer. Start it first, or add --alone: then only the other router changes",
    "other-runs": "this router hears the other one, so that one is not off, and both must change. For a host outside "
    "this cluster, add --host",
    "host-silent": "this host does not answer",
    "no-dns": "it cannot look up deb.debian.org, so nothing can be downloaded. Under System, DNS in Proxmox, enter a "
    "DNS server that answers, such as the address of your existing router",
    "no-debian": "it cannot connect to deb.debian.org. If the new container cannot either, the installation stops "
    "halfway",
    "no-quorum": "its Proxmox cluster has no quorum, so Proxmox starts no container. Start the other hosts. If they "
    "are gone for good, or you want to go on without them for now, run: pvecm expected 1",
    "on-trial": f"an earlier update was cut off. This router goes back by itself. Try again in {AGAIN_MINUTES} minutes",
    "newer-there": "it already has a newer version, {}. Get the newest Routemox first",
    "in-maintenance": "it is in maintenance. End that first, on the web page or with `routemox maintenance off`",
    "unconfirmed": "a change of the settings waits to be confirmed. Keep it or undo it first",
    "failing": "it has a problem now: {}",
    "not-one-active": "exactly one router must be active, and that is not so right now",
    "no-internet": "it has no internet access now, so nobody can tell whether the new version has it",
    "proxmox-firewall": "Proxmox's own firewall is on for these network cards: {}. If it is also on for the datacenter "
    "and the container, it blocks the router. Turn it off: in Proxmox, open the container, Network, the card, Firewall",
    "also-on-internet": "{} uses the same internet connection. If it is the router that Routemox replaces, turn it off "
    "first",
}


def printable(text):
    """What a container says goes to the terminal of root on the host, and must not control it."""
    return "".join(c if c.isprintable() else "?" for c in text)


def tell(problem):
    text = WORDS.get(problem.code, problem.code + (" {}" if problem.detail else "")).format(problem.detail)
    print(printable(f"{'STOP' if problem.stops else 'NOTE'} {problem.where}: {text}"))


def stop_for(problems):
    """Say them all. Does one of them speak against going on?"""
    for p in problems:
        tell(p)
    return any(p.stops for p in problems)


def gather(args, hosts, questions):
    if args.answers:
        answers = plan.from_json(args.answers.read_text())
        return replace(answers, places=tuple(replace(p, host=hosts.add(p.host)) for p in answers.places))
    found = existing(hosts.facts[hosts.here])
    if stop_for(plan.unfinished(found) or half_pair(hosts, found)):
        sys.exit(1)
    if not found:
        return questions.new()
    if len(found) > 1:
        already_here(found)
    host = hosts.add(found[0]["node"])
    first = update.look(hosts, host, found[0])
    problem = plan.before_second(first.router, first.site)
    if stop_for([problem] if problem else []) or stop_for(
        update.of_one(first)
    ):  # it gets this version, as in an update
        sys.exit(1)
    if problem and not questions.yes("Is the other router gone for good?"):
        sys.exit(1)
    answers = questions.second(host, found[0], first.site, first.router)
    changed = settings.trim(answers.site) != settings.trim(first.site)
    if changed and first.status.get("behind"):
        stop_for([plan.Problem(first.name, "behind")])
        sys.exit(1)
    return replace(answers, seen=first.seen, changed=changed)


def half_pair(hosts, guests):
    if len(guests) != 2:
        return []
    try:
        return update.half_pair([update.look(hosts, hosts.add(g["node"]), g) for g in guests])
    except subprocess.CalledProcessError:  # that host does not answer
        return []


def already_here(found):
    listed = ", ".join(f"{g['name']} ({g['id']} on {g['node']})" for g in found)
    sys.exit(f"Routemox is already here: {listed}. To make one of them again, remove its container first.")


def show(answers, facts):
    print("\nWhat will be made:")
    for p in answers.places:
        if p.router in answers.existing:
            print(f"  Router {p.router}: container {p.container} on {p.host} gets the new settings and restarts once")
            continue
        size = f"{plan.CORES} cores, {plan.MEMORY_MB} MB memory, {plan.DISK_GB} GB on {p.storage}"
        print(f"  Router {p.router}: container {p.container} on {p.host}, {size}")
        for name, at, state in (
            ("internet", p.wan, ", disconnected"),
            ("inside", p.inside, ", disconnected"),
            ("link", p.sync, ""),
            ("downloads", p.downloads, ", removed when done"),
        ):
            if at:
                print(f"      {name:<10}{at.bridge}{f' VLAN {at.vlan}' if at.vlan else ''}{state}")
    print(
        "  At each start of a router, its host loads the kernel modules it needs, turns off its own IPv6 on the WAN if "
        "it has a card there, and tells the router its container number (lxc.hook lines in /etc/pve/lxc/NUMBER.conf)"
    )
    for host, name in plan.internet_cards([(p.host, p.wan) for p in answers.places], facts):
        print(f"  On {host}: /etc/sysctl.d/60-routemox-{name}.conf, which turns off IPv6 for the host itself on {name}")
    print()


LOOK_SECONDS = 0.2


def until_over(over, count):
    """Wait until over holds count entries. Ctrl+C counts at every moment of it, which these do not give:
    - one long wait: a signal that comes just before Python begins to wait does not wake it up
    - wait() of concurrent.futures: a signal can leave a lock taken that the lanes need
    - this loop inside carry_out: a signal at the jump back to its start gets past the except there"""
    while len(over) < count:
        time.sleep(LOOK_SECONDS)


def carry_out(steps, hosts, done=None, then="nothing was undone", begun=None):
    """Run the steps in order; lanes next to each other run at the same time. Everything stops at the first failure.
    begun, done: lists that get each step that began, and each that worked. then: what a failure means."""
    failed = threading.Event()
    numbered = list(enumerate(steps, 1))

    def run(lane, over):
        try:
            work(lane)
        finally:
            over.append(lane)

    def work(lane):
        with tempfile.NamedTemporaryFile(prefix="routemox-install-", suffix=".log", delete=False) as log:
            for i, step in lane:
                if failed.is_set():
                    break
                print(f"[{i}/{len(steps)}] {step.host}  {step.title}", flush=True)
                if begun is not None:
                    begun.append(step)
                if not hosts.run(step, log):
                    failed.set()
                    last = Path(log.name).read_text(errors="replace").splitlines()[-15:]
                    print("\n".join(f"    {printable(line)}" for line in last))
                    print(f"FAILED at step {i}, and {then}. The full log is {log.name}", flush=True)
                    return
                if done is not None:
                    done.append(step)
        for line in Path(log.name).read_text(errors="replace").splitlines():
            if line.startswith(plan.NOTE):  # it did not stop anything, and nobody would see it in a log that is deleted
                print(f"    {printable(line)}", flush=True)
        Path(log.name).unlink()

    for _, group in itertools.groupby(numbered, key=lambda n: bool(n[1].lane)):
        lanes = {}
        for n in group:
            lanes.setdefault(n[1].lane, []).append(n)
        with ThreadPoolExecutor() as pool:
            try:
                over = []
                running = [pool.submit(run, lane, over) for lane in lanes.values()]
                until_over(over, len(running))
                for one in running:
                    one.result()
            except BaseException:  # Ctrl+C while Python starts a thread can arrive as a RuntimeError about a lock
                failed.set()
                for step in hosts.stop():
                    print(f"\nStopping once this has ended: {step.host}  {step.title}", flush=True)
                raise  # once every step has ended
        if failed.is_set():
            return False
    return True


SHORT = 200  # bytes; a longer file is not shown


def list_commands(steps):
    for step in steps:
        given = ""
        if step.stdin is not None:
            short = len(step.stdin) < SHORT
            given = f"  < {shlex.quote(step.stdin.decode()) if short else f'{len(step.stdin):,} bytes'}"
        print(f"{step.host}: {shlex.join(step.command)}{given}")


def devices_in(file):
    """(the devices in this file, [Problem])"""
    try:
        return around.read(around.text_of(file.read_bytes()))
    except OSError:
        return [], [plan.Problem(str(file), "no-such-file")]
    except ValueError:
        return [], [plan.Problem(str(file), "not-a-text")]


def with_devices(answers, devices):
    """The devices get their reservations."""
    site, problems = around.reserve(answers.site, devices)
    stop_for(problems)
    print("\nThese devices keep their address or their name:")
    for d in site["reservations"]:
        print(f"  {d['name']:<{settings.LONGEST_NAME}} {d['mac']}  {d.get('address', 'an automatic address')}")
    return replace(answers, site=site)


def needed(site, letters):
    """({address: which router needs it}, the gateways' addresses) in every network. letters: routers that are not
    connected yet"""
    networks = settings.check(site).networks.values()
    return {str(n.router(x)): f"router {x}" for n in networks for x in letters}, [str(n.gateway) for n in networks]


def with_addresses(hosts, looked):
    """{address: MAC address} in the network of this host, if these routers will serve it. Not those that the existing
    router answers for: it may do so for others too."""
    way_out = hosts.facts[hosts.here]["way_out"] or {}
    try:
        networks = {str(n.subnet) for n in settings.check(looked[0].site).networks.values()}
    except settings.SettingsError:  # those of another version
        return {}
    if way_out.get("network") not in networks:
        return {}
    found = around.in_use(way_out)
    old = found.get(way_out["gateway"])
    return {address: mac for address, mac in found.items() if mac != old}


def in_the_way(answers, facts, here):
    """Devices with an address of the new routers. The existing router may have the gateway's: it will be off."""
    way_out = facts[here]["way_out"] or {}
    try:
        own, gateways = needed(answers.site, [p.router for p in answers.places if p.router not in answers.existing])
    except settings.SettingsError:
        return []  # said already
    guests = plan.addresses_of_guests(facts)  # said already, and may be the existing router
    if not answers.existing:
        own |= {a: "gateway" for a in gateways if a != way_out.get("gateway")}
    return around.in_the_way(way_out, {a: whose for a, whose in own.items() if a not in guests})


def online(hosts, names):
    """Each of these hosts that cannot reach Debian's servers: [Problem]. Asked before anything is made: a wrong DNS
    server, for example from the network in which the host was installed, would otherwise only show in the middle."""
    found = []
    for name in names:
        # one address of each kind is tried, for 4 seconds. So only the question for the name can use up all the time
        limited = f"timeout {host_facts.ONLINE_SECONDS} python3 -c {shlex.quote(host_facts.ONLINE)}; true"
        said = hosts.output(name, ("sh", "-c", limited)).split()[-1:]
        if said != ["yes"]:
            code = "no-debian" if said in (["no-debian"], ["named"]) else "no-dns"
            found.append(plan.Problem(name, code, stops=code == "no-dns"))
    return found


def install(args, hosts, questions):
    devices = []
    if args.devices:  # before the questions, so that no answer is lost
        there = existing(hosts.facts[hosts.here])
        if stop_for(plan.unfinished(there)):
            return 1
        if args.answers or there:
            sys.exit("--devices is for a new installation with questions. Otherwise use the page “Devices”.")
        devices, wrong = devices_in(args.devices)
        if stop_for(wrong):
            return 1
    if stop_for(online(hosts, [hosts.here])):  # before the questions, too
        return 1
    answers = gather(args, hosts, questions)
    if devices:
        answers = with_devices(answers, devices)
    others = plan.others(answers, hosts.facts)
    if others and not args.answers:  # on a second host outside the cluster, which was not known before
        already_here([g for _, g in others])
    problems = plan.problems(answers, hosts.facts)
    problems += in_the_way(answers, hosts.facts, hosts.here)
    problems += online(hosts, dict.fromkeys(p.host for p in answers.places if p.host != hosts.here))
    show(answers, hosts.facts)
    if stop_for(problems):
        return 1
    if len(answers.places) == 2:
        answers = replace(answers, link=plan.new_link())
    steps = plan.steps(answers, hosts.facts)
    if args.dry_run:
        list_commands(steps)
        return 0
    if not args.yes and not questions.yes("Go ahead?"):
        return 1
    begun, done, good = [], [], False
    try:
        good = carry_out(steps, hosts, done, begun=begun)
    finally:  # also after Ctrl+C
        if not good:
            left = plan.removal(answers, hosts.facts, begun, done)
            if left:
                print("To remove what was made, as far as it is there:")
            for host, command in left:
                print(f"  on {host}: {command}")
    if not good:
        return 1
    first = next((p for p in answers.places if p.router in answers.existing), answers.places[0])
    # Also when a router was added: the first one may come from an installation that never got this far
    if not answers.existing or not hosts.output(first.host, plan.people(first)).strip():
        # neither router is active yet, because they are not connected
        command = ("pct", "exec", str(first.container), "--", COMMAND, "account", "admin", "--anyway")
        password = hosts.output(first.host, command).strip()
        site = settings.check(answers.site)
        gateway = next(n for n in site.networks.values() if n.web_page).gateway
        page = f"http{'s' if site.https else ''}://{gateway}"
        print(f"\nThe web page will be at {page}. Sign in as admin with this one-time password: {printable(password)}")
    command = shlex.join(connect_command(answers, hosts))
    in_use = plan.in_use_already(hosts.facts)
    before = f"Leave router {first.router} on, and run" if in_use else "When you want to change over, run"
    print(f"\nInstalled, and not connected yet. {before}: {command}")
    if not in_use:  # the guide on the internet cannot be opened then
        back = shlex.join(connect_command(answers, hosts, "disconnect"))
        print(
            f"To go back to your existing router later: run {back}, plug the modem into the existing router, and turn "
            "the existing router on."
        )
        print(
            f"The guide is in this folder too, for when there is no internet access: {plan.SOURCE / 'docs/install.md'}"
        )
    return 0


def connect_command(answers, hosts, what="connect"):
    """Names every host outside this cluster, because they cannot be found from here."""
    near = {hosts.here, *hosts.facts[hosts.here]["cluster"]}
    far = dict.fromkeys(p.host for p in answers.places if p.host not in near)
    return ("./install", what, *(word for host in far for word in ("--host", host)))


def find(args, hosts):
    """Look at every host that has one of the routers. Returns those that do not answer."""
    wanted = [g for g in existing(hosts.facts[hosts.here]) if not args.container or g["id"] in args.container]
    silent = []
    for name in dict.fromkeys([g["node"] for g in wanted] + args.host):
        try:
            hosts.add(name)
        except subprocess.CalledProcessError:
            silent.append(name)
    return silent


def switch(args, hosts, questions, connected):
    silent = [plan.Problem(name, "host-silent", stops=connected) for name in find(args, hosts)]
    # going back to the existing router must always be possible, also when one of the hosts is off
    if stop_for(silent + plan.without_quorum(hosts.facts, stops=connected)):
        return 1
    if len(plan.routers(hosts.facts, args.container)) > 2:
        sys.exit("There are more than two routers here. Say which with --container.")
    if connected:
        found = plan.routers(hosts.facts, args.container)
        if stop_for(plan.unfinished(g for _, g in found)):
            return 1
        stop_for(plan.filtered(hosts.facts, args.container))
        looked = [update.look(hosts, host, g) for host, g in found]
        letters = {r.container: r.router for r in looked}
        if stop_for(update.half_pair(looked) or plan.before_connecting(hosts.facts, letters, args.container)):
            return 1
    else:
        for p in plan.one_missing(hosts.facts, args.container, "other-stays"):
            tell(p)
    steps = plan.switch(hosts.facts, connected, args.container)
    if not steps:
        print("Nothing to do.")
        return 0
    first = connected and not plan.in_use_already(hosts.facts, args.container)
    there = with_addresses(hosts, looked) if first else {}
    if first and not there:  # it is too large, or this host is in another one
        print("NOTE which addresses are in use could not be asked, so devices may get others.")
    if args.dry_run:
        list_commands([*plan.keep_leases(hosts.facts, there, args.container), *steps])
        return 0
    if first and not args.yes:
        print("Now turn off your existing router, or disconnect it, and connect the modem to the WAN port.")
        if not questions.yes("Is that done?"):
            return 1
    if connected and stop_for(still_there(hosts, looked, first)):
        return 1
    if first:  # once more: a device may have slept before
        there |= with_addresses(hosts, looked)
        steps = [*plan.keep_leases(hosts.facts, there, args.container), *steps]
    if not connected:  # each by itself: one that cannot be reached must not keep the others connected
        return 0 if all([carry_out([s], hosts) for s in steps]) else 1
    if not carry_out(steps, hosts):
        return 1
    works = [r for r in looked if r.connected and r.active]
    if len(looked) == 2 and works:  # the other one was just added
        then = "both routers are connected. The overview on the web page shows what is missing"
        return 0 if carry_out(update.wait(works[0], "standby"), hosts, then=then) else 1
    return 0


def still_there(hosts, looked, first):
    """Devices with an address of the routers that are about to be connected, such as the existing router or a lost
    one that is back. first: none of ours works yet, so nobody may have the gateway's address."""
    new = [r for r in looked if not r.connected]
    if not new:
        return []
    own, gateways = needed(new[0].site, [r.router for r in new])
    own |= dict.fromkeys(gateways if first else (), "gateway")
    found = around.in_the_way(hosts.facts[hosts.here]["way_out"], own)
    return [replace(p, code="existing-router-on" if p.where == "gateway" else "in-the-way") for p in found]


RESULTS = {
    "done": "Version {0} is in use now.",
    "failed": "Version {0} is not in use. Every router has the version it had before.",
    "half": "One router has version {0}, the other one not yet. Both work. Run ./install {1} again.",
    "stuck": f"One router did not get its version back. It tries again by itself within {TRIAL_MINUTES} minutes.",
}


def look(args, hosts):
    """The routers, or None if something speaks against giving them another version now."""
    silent = [plan.Problem(name, "host-silent", stops=not args.alone) for name in find(args, hosts)]
    there = plan.routers(hosts.facts, args.container)
    if stop_for(plan.without_quorum(hosts.facts) or plan.unfinished(g for _, g in there)):
        return None
    stop_for(plan.filtered(hosts.facts, args.container))
    with ThreadPoolExecutor() as pool:
        found = list(pool.map(lambda r: update.look(hosts, *r), there))
    if not found:
        sys.exit("There is no router here.")
    stops = stop_for(silent + update.problems(found, back=args.command == "back", alone=args.alone))
    if not args.dry_run:
        carry_out([s for r in found if r.trial for s in update.wake(r)], hosts)
    return None if stops else [r for r in found if r.router]


def renew(args, hosts, questions):
    found, to = look(args, hosts), update.mine()
    if not found:
        return 1
    print_versions(found, to)
    if all(r.has(to) for r in found):
        steps = [s for r in found for s in update.on_host(r)]  # the address of the web page may have changed since
        if args.dry_run:
            list_commands(steps)
        elif steps:
            return 0 if carry_out(steps, hosts) else 1
        if not steps:
            print("Nothing to do.")
        return 0
    old = next(r for r in found if not r.has(to))
    print_defaults(update.new_defaults(old.site, old.defaults, settings.DEFAULTS))
    return replace_versions(args, hosts, questions, found, to)


def go_back(args, hosts, questions):
    found = look(args, hosts)
    if not found:
        return 1
    to = update.before(found)
    if not to:
        print("STOP there is no other version here. A router keeps the one that its last update replaced.")
        return 1
    print_versions(found, to)
    for other in update.common(found):
        if other != to:
            print(f"This finishes the change to version {to.number}. To get version {other.number}, run it once more.")
    one = next((r for r in found if r.active and not r.has(to)), None) or next(r for r in found if not r.has(to))

    def ask(*command):
        return hosts.output(one.host, ("pct", "exec", str(one.container), "--", *command))

    site, first = one.site, []
    good = update.understood(ask(*update.reads(to, update.SITE)))
    if good is False:
        good = update.understood(ask(*update.reads(to, update.kept_settings(to))))
        if good is False:
            print(f"STOP version {to.number} understands neither today's settings nor those from when it was replaced.")
            return 1
        # the version in use puts them in place, and leaves out what is a default there
        site = settings.trim(json.loads(ask(COMMAND, "settings", update.kept_settings(to))), one.defaults)
        first = update.old_settings(one, to, alone=bool(left_out(found)))
        print(f"\nVersion {to.number} does not understand today's settings. It gets those from when it was replaced:")
        for where, now, then in differences(one.site, site):
            print(printable(f"  {'.'.join(where)}: {said(now)} -> {said(then)}"))
    if good is None:
        print(f"STOP version {to.number} did not say whether it understands the settings.")
        return 1
    try:
        defaults = json.loads(ask(*update.asked(to, "defaults")))
    except (subprocess.CalledProcessError, ValueError):
        defaults = {}
        tell_unknown_defaults(to)
    print_defaults(update.new_defaults(site, one.defaults, defaults))
    return replace_versions(args, hosts, questions, found, to, first)


def left_out(found):
    """The router that is off, if only one of a pair gets another version."""
    return settings.other(found[0].router) if len(found) == 1 and found[0].routers == 2 else None


def said(value):
    return "nothing" if value is MISSING else json.dumps(value)


def print_versions(found, to):
    for r in sorted(found, key=lambda r: r.router):
        now = f"version {r.version or 'unknown'}, "
        now = "has this version already" if r.has(to) else f"{now}gets version {to.number or 'unknown'}"
        print(f"  Router {r.router}: container {r.container} on {r.host}, {now}")


def print_defaults(changed):
    if changed:
        print("\nThese defaults differ in that version. What you set to something else stays as it is:")
    for where, before, after in changed:
        both = " -> ".join("(not there)" if v is None else json.dumps(v) for v in (before, after))
        print(printable(f"  {where}: {both}"))


def tell_unknown_defaults(version):
    print(f"\nVersion {version.number} did not say what its defaults are, so changes of them are not listed here.")


def tell_unknown_settings():
    print("The routers may use the older settings now. The page “History” shows it, and can undo that.")


def tell_older_settings():
    print(
        "The routers use the older settings now. To get the others back: once every router has the newer version, undo"
    )
    print("the last change on the page “History”.")


def replace_versions(args, hosts, questions, found, to, first=()):
    """first: steps that must work before any router gets the other version."""
    if args.dry_run:
        list_commands(first)
        update.carry_out(found, lambda steps: list_commands(steps) or True, to)
        return 0
    away = plan.WITHOUT_OTHER_SECONDS if left_out(found) else plan.RESTART_SECONDS
    print(
        f"The router restarts. For about {away} seconds there is no internet access, no DNS, no DHCP "
        "and no traffic between your networks."
        if len(found) == 1
        else f"The routers restart one after the other. Internet access is interrupted once, for up to {PAUSE_SECONDS} "
        "seconds."
    )
    if not args.yes and not questions.yes("Go ahead?"):
        return 1
    result, replaced = None, False
    try:
        if first and not carry_out(first, hosts, then="no router got another version"):
            return 1
        replaced = bool(first)
        result = update.carry_out(found, lambda steps: carry_out(steps, hosts, then="this stops here"), to)
        print(f"\n{RESULTS[result].format(to.number, args.command)}")
        if result == "done" and left_out(found):
            print(f"Router {left_out(found)} did not take part. When it runs again: ./install {args.command}")
    except KeyboardInterrupt:
        if first and not replaced:
            tell_unknown_settings()
        raise
    finally:  # also after Ctrl-C
        if replaced and result != "done":
            tell_older_settings()
    return 0 if result == "done" else 1


def list_devices(hosts):
    way_out = hosts.facts[hosts.here]["way_out"]
    if not around.can_search(way_out):
        sys.exit(f"This host is in no network of the size /{around.LARGEST} or smaller that it could search.")
    cards = [plan.card(text) for g in hosts.facts[hosts.here]["guests"] for text in g["cards"].values()]
    guests = {v.lower() for c in cards for v in c.values() if settings.MAC.fullmatch(v.lower())}
    print("\n".join(around.listing(way_out, guests)))
    return 0


COMMANDS = ("install", "connect", "disconnect", "update", "back", "devices")


def lock(args):
    """The hosts, with nobody else changing them. Going back to the existing router must always be possible, so
    there someone who left another ./install at a question is only pointed out."""
    if args.dry_run or args.command == "devices":
        return Hosts()
    try:
        hosts = Hosts(alone=True)
        if args.command == "disconnect":
            find(args, hosts)
        return hosts
    except (Busy, subprocess.CalledProcessError) as error:
        if args.command != "disconnect":
            raise
        if isinstance(error, Busy):
            tell(plan.Problem(error.args[0], "busy", error.args[1], stops=False))
        return Hosts()


def main(argv=None):
    parser = argparse.ArgumentParser(prog="install", description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("command", nargs="?", choices=COMMANDS, default="install")
    parser.add_argument("--dry-run", action="store_true", help="list every command and change nothing")
    parser.add_argument("--yes", action="store_true", help="do not ask before starting")
    parser.add_argument("--answers", type=Path, help="answers from a JSON file instead of questions")
    parser.add_argument(
        "--container", type=int, action="append", default=[], help="only this router; may be given twice"
    )
    parser.add_argument("--host", action="append", default=[], help="the second host, if it is not in this cluster")
    parser.add_argument(
        "--devices", type=Path, help="install: a file with the devices that keep their address, see ./install devices"
    )
    parser.add_argument(
        "--alone", action="store_true", help="update, back: change one router of a pair while the other one is off"
    )
    args = parser.parse_args(argv)
    for lost in (signal.SIGHUP, signal.SIGTERM):  # a terminal that closes is like Ctrl+C, but not with nohup
        if signal.getsignal(lost) != signal.SIG_IGN:
            signal.signal(lost, signal.default_int_handler)
    if signal.getsignal(signal.SIGINT) == signal.SIG_IGN:  # in the background of a script. Then the steps would ignore
        signal.signal(signal.SIGINT, lambda *_: None)  # it too, and `Hosts.stop` could not end them (execve(2))
    try:
        if args.command in ("install", "update"):  # going back to the existing router must always be possible
            update.here()
    except (OSError, ValueError):
        print("FAILED the file VERSION is missing or damaged. Run: git checkout VERSION")
        return 1
    try:
        hosts = lock(args)
        questions = Questions(hosts)
        if args.command == "install":
            return install(args, hosts, questions)
        if args.command == "update":
            return renew(args, hosts, questions)
        if args.command == "back":
            return go_back(args, hosts, questions)
        if args.command == "devices":
            return list_devices(hosts)
        return switch(args, hosts, questions, args.command == "connect")
    except Busy as busy:
        tell(plan.Problem(busy.args[0], "busy", busy.args[1]))
    except (KeyboardInterrupt, EOFError):
        print("\nStopped.")
        if args.command in ("update", "back"):
            print(f"A router with a version on trial goes back by itself within {TRIAL_MINUTES} minutes.")
    except subprocess.CalledProcessError as error:
        print(f"FAILED {shlex.join(map(str, error.cmd))}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
