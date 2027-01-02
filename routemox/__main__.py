"""python3 -m routemox check SETTINGS
python3 -m routemox generate SETTINGS --router a --out FOLDER

On a router:
routemox setup --router a   put the generated files in place and choose what starts
routemox services           list services that should run and do not
routemox settings [FILE]    print the settings, or those in another file, as JSON
routemox defaults           print what counts for each setting that is not in the file
routemox status             what this router and the other one last reported
routemox history            list every change of the settings. If two have the same number, it shows their ids too, and
                            `show`, `undo` and `back` accept an id instead of a number
routemox timeline           list what happened: failovers, outages, devices, updates
routemox show NUMBER        what one change did
routemox change FILE        try other settings on both routers. Without `confirm`, they are undone after CONFIRM minutes
routemox undo NUMBER        take back one change and keep the later ones
routemox back NUMBER        use all settings as they were after that change
routemox restore FILE       use the settings from a backup
routemox confirm            keep the change that is waiting
routemox cancel             go back at once
routemox backup             print the settings, to keep somewhere else. Passwords and certificates are not in it
routemox account NAME       a one-time password for the web page, for an old or new account, on the active router;
                            --viewer: may only look; --anyway: on this router, whether it is active or not;
                            --no-code: only turn off its second factor, for someone who lost the app and the codes
routemox wait WHAT          wait until this router has internet access, or the other router could take over (standby)
routemox handover           make the other router active; --anyway where that is allowed; --force: also if it has a
                            fault or does not answer
routemox maintenance [a|b|off]   router a or b stays on standby while someone works on it; without a word, say which one
routemox block MAC          take the internet from a device; --minutes N: only for so long
routemox allow MAC          give it back. Without a MAC address, both list the devices that are blocked
routemox wake MAC           wake a computer that is asleep or off (Wake-on-LAN)
routemox watch              run all the time (a service does this)
routemox changed ... STATE  keepalived calls this when the router becomes active or idle
routemox new-list           get the newest DNS blacklist now
routemox new-attackers      get the newest lists of known attackers now
routemox lapse, catch-up, answer, safe-to-update, tailscale, load-blocked, share-blocked, share-seen,
         send-backup, send-name, wireguard, renew-certificate, acme-hook   used by the program itself"""

import argparse
import collections
import datetime
import json
import sys
import time
from pathlib import Path

from routemox import (
    accounts,
    acme,
    attackers,
    blocked,
    blocklist,
    change,
    control,
    event_text,
    generate,
    handover,
    health,
    leases,
    link,
    live,
    maintenance,
    offsite,
    ondemand,
    public_name,
    seen,
    settings,
    setup,
    tailscale,
    timeline,
    wake,
)
from routemox import wireguard as vpn
from routemox.history import ID, MISSING
from routemox.machine import NOTE

SITE = Path("/") / setup.SITE
COMMANDS = (
    *(
        "check",
        "generate",
        "setup",
        "services",
        "settings",
        "defaults",
        "status",
        "wait",
        "handover",
        "maintenance",
        "watch",
        "changed",
        "tailscale",
        "wake",
    ),
    "safe-to-update",
    "keep-leases",
    *("history", "timeline", "show", "change", "undo", "back", "restore", "confirm", "cancel", "backup", "account"),
    *("lapse", "catch-up", "answer", "new-list", "new-attackers"),
    *(
        "block",
        "allow",
        "load-blocked",
        "share-blocked",
        "share-seen",
        "send-backup",
        "send-name",
        "wireguard",
        "renew-certificate",
        "acme-hook",
    ),
)


def which(text):
    """The number of a change, or its id"""
    if ID.fullmatch(text):
        return text
    return int(text)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="routemox",
        description=__doc__.replace("CONFIRM", str(change.CONFIRM_SECONDS // 60)),
        formatter_class=argparse.RawTextHelpFormatter,
    )
    commands = parser.add_subparsers(dest="command", required=True)
    for name in COMMANDS:
        command = commands.add_parser(name)
        if name in ("check", "generate", "change", "restore"):
            command.add_argument("settings", type=Path)
        if name == "settings":
            command.add_argument("settings", type=Path, nargs="?", default=SITE)
        if name in ("generate", "setup"):
            command.add_argument("--router", choices=settings.ROUTERS, required=True)
        if name == "generate":
            command.add_argument("--out", type=Path, required=True)
        if name == "setup":
            command.add_argument("--chosen", action="store_true", help="somebody chose these settings just now")
        if name in ("show", "undo", "back"):
            command.add_argument("number", type=which)
        if name == "account":
            command.add_argument("name")
            command.add_argument("--viewer", action="store_true")
            command.add_argument("--no-code", action="store_true")
        if name in ("change", "undo", "back", "restore"):
            command.add_argument("--label", default="", help="a few words to find it by")
        if name == "maintenance":
            command.add_argument("which", choices=(*settings.ROUTERS, "off"), nargs="?")
        if name in ("handover", "maintenance", "change", "undo", "back", "restore", "account"):
            command.add_argument("--anyway", action="store_true")
        if name == "acme-hook":
            command.add_argument("words", nargs=5)
        if name == "wireguard":
            command.add_argument("which", choices=("up", "down"))
        if name in ("block", "allow"):
            command.add_argument("mac", nargs="?")
        if name == "block":
            command.add_argument("--minutes", type=int)
        if name == "wake":
            command.add_argument("mac")
        if name == "handover":
            command.add_argument("--force", action="store_true")
        if name == "wait":
            command.add_argument("what", choices=live.CONDITIONS)
        if name == "changed":
            command.add_argument("words", nargs="+")
    args = parser.parse_args(argv)
    try:
        return run(args)
    except settings.SettingsError as error:
        print("REFUSED")
        for p in error.problems:
            print(f"{p.where}: {p.code} {p.detail}".rstrip(), file=sys.stderr)
        return 1
    except change.Refused as error:
        print("REFUSED")
        for r in error.refusals:
            print(f"{r.code}: {control.WORDS[r.code].format(r.detail)}{'' if r.final else ' (--anyway is possible)'}")
        return 1


def change_settings(args):
    """Everything about the history and changes."""
    changes = change.Changes(this_router())
    if args.command == "history":
        entries = changes.history.entries()
        used, unused = collections.Counter(e.number for e in entries), {e.id for e in changes.apart()}
        for e in entries:
            # two changes have the same number if both routers were changed while apart. Then only the id is clear
            more = f"  id {e.id}" if used[e.number] > 1 or e.id in unused else ""
            more += "  NOT-USED" if e.id in unused else ""
            print(f"{e.number:>4}  {local(e.at)}  {e.kind:<9} {e.by}  {e.label}".rstrip() + more)
        waiting = changes.pending()
        if waiting:
            until = time.strftime("%X", time.localtime(waiting["until"]))
            what = "is being tried" if waiting.get("trying") else f"waiting to be confirmed until {until}"
            print(f"{waiting['entry']['number']:>4}  {what}")
    elif args.command == "timeline":
        for e in reversed(timeline.everything(changes.kept / "events", changes.history.entries())):
            at = datetime.datetime.fromtimestamp(e["at"] / 1000, datetime.UTC).isoformat()
            print(f"{local(at)}  {event_text.text(e)}")
    elif args.command == "show":
        for where, before, after in changes.differences(args.number):
            print(f"{'.'.join(where)}: {shown(before)} -> {shown(after)}")
    elif args.command == "backup":
        print(f"# Routemox backup, {time.strftime('%Y-%m-%d %H:%M %Z')}")
        print(changes.text(), end="")
    elif args.command == "confirm":
        number, told = changes.confirm()
        print(f"KEPT {number}")
        if changes.site().pair and not told:
            print("The other router does not answer. It gets the change when it is back.")
    elif args.command in ("cancel", "lapse"):
        failed = changes.cancel() if args.command == "cancel" else changes.lapse()
        print("NOT-LAPSED" if failed is None else f"WENT-BACK {' '.join(failed)}".rstrip())
    elif args.command == "catch-up":
        failed = changes.catch_up()
        print(f"FAILED {' '.join(failed)}" if failed else "CAUGHT-UP")
    elif args.command == "new-list":
        problem = blocklist.Blocklist(changes).renew(live.read_text(live.RUN / "role") == live.ACTIVE)
        print(f"FAILED {problem}" if problem else "OK")
        return 1 if problem else 0
    elif args.command == "new-attackers":
        problems = attackers.Attackers(changes).renew(live.read_text(live.RUN / "role") == live.ACTIVE)
        print("\n".join(f"FAILED {name} {code}" for name, code in problems.items()) or "OK")
        return 1 if problems else 0
    elif args.command == "account":
        role = accounts.VIEWER if args.viewer else accounts.ADMIN
        people = control.Control(this_router(), changes)
        if not args.anyway and not people.may_change_people():
            raise change.Refused(change.Refusal("not-active", final=False))
        if args.no_code:
            people.take_second(args.name)
            print("OK")
            return 0
        print(people.give_password(args.name, role))
    elif args.command in ("block", "allow", "load-blocked", "share-blocked"):
        return block(args, blocked.Blocked(changes))
    elif args.command == "share-seen":
        here = seen.Seen(changes.kept, changes.running)
        return 0 if here.tell(changes.partner, changes.clock()) else 1
    elif args.command == "send-backup":
        state = offsite.Offsite(changes).send() if changes.site().backup else {}
        print(f"FAILED {state['problem']}: {state['said']}" if state.get("problem") else "OK")
        return 1 if state.get("problem") else 0
    elif args.command == "send-name":
        state = public_name.PublicName(changes).send() if changes.site().public_name.update else {}
        print(f"FAILED {state['problem']}" if state.get("problem") else "OK")
        return 1 if state.get("problem") else 0
    elif args.command == "renew-certificate":
        state = acme.Acme(changes).renew() if changes.site().page_name else {}
        print(f"FAILED {state['problem']}" if state.get("problem") else "OK")
        return 1 if state.get("problem") else 0
    elif args.command == "acme-hook":
        method, kind, name, _, value = args.words
        return 0 if acme.Acme(changes).hook(method, kind, name, value) else 1
    elif args.command == "wireguard":
        problem = vpn.up(Path("/"), changes.run) if args.which == "up" else vpn.down(changes.run)
        print(f"FAILED {problem}" if problem else "OK")
        return 1 if problem else 0
    elif args.command == "answer":
        link.answer(changes)
    else:
        more = {"label": args.label, "anyway": args.anyway}
        if args.command == "change":
            entry = changes.propose(settings.read(args.settings.read_text()), BY, **more)
        elif args.command == "restore":
            entry = changes.restore(args.settings.read_text(), BY, **more)
        else:
            entry = (changes.undo if args.command == "undo" else changes.back_to)(args.number, BY, **more)
        print(f"WAITING {entry.number}")
        print(f"In use now. Keep it with `routemox confirm` within {change.CONFIRM_SECONDS} seconds, or it is undone.")
    return 0


def block(args, devices):
    """Which devices may not use the internet."""
    if args.command == "load-blocked":
        return 0 if devices.load() else 1
    if args.command == "share-blocked":
        return 0 if devices.tell() else 1
    if args.mac:
        minutes = getattr(args, "minutes", None)
        done = control.block(devices.changes, args.mac, BY, minutes, args.command == "allow")
        print("SET" if done["works"] else "NOT-YET\nThe firewall did not accept it. The router tries again by itself.")
        if not done["saved"]:
            print("It could not be saved, so it is lost when this router restarts. Is the disk full?")
        if done["told"] is False:
            print("The other router does not answer, or has an older version of Routemox. It hears of it when it can.")
    for mac, entry in sorted(devices.in_force().items()):
        until = f"until {time.strftime('%x %X', time.localtime(entry['until']))}" if entry["until"] else "for good"
        print(f"{mac} {until}, by {entry['by']}")
    return 0


BY = "command line"


def shown(value):
    return "nothing" if value is MISSING else json.dumps(value)


def local(at):
    return datetime.datetime.fromisoformat(at).astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")


def this_router():
    return json.loads(live.health.FACTS.read_text())["router"]


def run(args):
    if args.command in COMMANDS[COMMANDS.index("history") :]:
        return change_settings(args)
    text = getattr(args, "settings", SITE).read_text()
    if args.command == "settings":
        print(json.dumps(settings.read(text)))
        return 0
    if args.command == "defaults":
        print(json.dumps(settings.DEFAULTS))
        return 0
    if args.command == "status":
        for name in ("status", "partner"):
            print(json.dumps({name: live.read_json(live.RUN / f"{name}.json", None)}))
        return 0
    site = settings.load(text)
    if args.command == "watch":
        live.Watch(this_router(), site).forever()
    if args.command == "keep-leases":  # from the install script: [[MAC address, address]]
        print(f"{NOTE}{leases.keep(site, json.load(sys.stdin), health.kea)}")
        return 0
    if args.command == "wait":
        return 0 if live.wait(args.what) else 1
    if args.command == "handover":
        router = this_router()
        result, refused = live.hand_over(router, site, args.anyway, BY, force=args.force)
        print(result)
        for r in refused:
            hint = " (--force is possible)" if r.forceable else "" if r.final else " (--anyway is possible)"
            print(f"{r.code}: {handover.text(r, router)}{hint}")
        return 0 if result == "MOVED" else 1
    if args.command == "maintenance":
        if args.which:
            router, which = this_router(), None if args.which == "off" else args.which
            result, refused = live.maintain(router, site, which, args.anyway, BY)
            print(result)
            for r in refused:
                print(f"{r.code}: {handover.text(r, router)}{'' if r.final else ' (--anyway is possible)'}")
            if result != "SET":
                return 1
        print(f"router in maintenance: {maintenance.read(live.KEPT, live.RUN)['router'] or 'none'}")
        return 0
    if args.command == "changed":
        # GROUP or INSTANCE, its name, the new state, and the priority (keepalived.conf(5))
        live.changed(args.words[-2], site)
        return 0
    if args.command == "tailscale":
        tailscale.Tailscale(site, this_router()).bring_up()
        return 0
    if args.command == "wake":
        sent = wake.wake(site, blocked.wanted(args.mac)[0])
        print(f"SENT {' '.join(sent)}" if sent else "FAILED")
        return 0 if sent else 1
    if args.command == "check":
        return 0
    if args.command == "safe-to-update":
        return 0 if live.safe_to_update(site, time.time()) else 1
    if args.command == "services":
        # the page is asked for too, because its programs normally do not run
        stopped = [*setup.not_running(site), *([] if ondemand.page_answers() else ["routemox-web.service"])]
        for service in stopped:
            print(service)
        return 1 if stopped else 0
    if args.router not in site.routers:
        print(f"routers: no-such-router {args.router}", file=sys.stderr)
        return 1
    if args.command == "setup":
        setup.setup(args.router, chosen=args.chosen)
        return 0
    for path, content in generate.files(site, args.router).items():
        target = args.out / path.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)
    return 0


if __name__ == "__main__":
    sys.exit(main())
