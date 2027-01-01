"""What an event of the timeline says in words. The only place for these words: the web page, the email alerts and the
command line all show them."""

FAILED = {
    "firewall": "the firewall",
    "dns": "DNS",
    "dhcp": "DHCP",
    "inside-network": "its LAN connection (check the cable)",
    "settings": "using the newest settings",
    "backup": "the automatic backup",
    "wireguard": "WireGuard",
    "certificate": "the certificate from Let's Encrypt",
    "public-name": "the public name (dynamic DNS)",
    "logs": "sending its logs to the syslog server",
}
CHANGES = {
    "installed": "Installed",
    "change": "Changed",
    "undo": "Undone",
    "back": "Gone back",
    "restore": "Restored",
    "setup": "Install script",
}


def lasted(seconds):
    if seconds < 90:
        return f"{seconds} seconds"
    if seconds < 90 * 60:
        return f"{round(seconds / 60)} minutes"
    return f"{round(seconds / 3600)} hours" if seconds < 48 * 3600 else f"{round(seconds / 86400)} days"


def failed(names):
    return ", ".join(FAILED.get(n, n) for n in names)


def this(e):
    return f"Router {e['router'].upper()}"


def both(e):
    return {"a": "router B", "b": "router A"}[e["router"]]


def device(e):
    return e.get("name") or e.get("address") or e["mac"]


def blocked(e):
    how_long = f" for {lasted(e['minutes'] * 60)}" if e.get("minutes") else ""
    return f"{e['by']} blocked {device(e)} from the internet{how_long}."


def place(e):
    return f" It has {e['address']} in {e['network']}." if e.get("network") else ""


def after(e):
    """Unknown if two clocks differ."""
    return f" after {lasted(e['seconds'])}" if isinstance(e.get("seconds"), int) else ""


WHY = {
    "asked": lambda e: f" Requested by {e['by']}." if e.get("by") else " Someone requested it.",
    "internet": lambda e: f" Before that, {both(e)} had no internet access.",
    "fault": lambda e: f" Before that, {both(e)} had a problem with {failed(e.get('failed') or [])}.",
    "silent": lambda e: f" Before that, {both(e)} stopped answering.",
    "started": lambda e: " It had just started.",
}


def started(e):
    off = f" It had been off for about {lasted(e['off'])}." if (e.get("off") or 0) >= 120 else ""
    return f"{this(e)} started.{off}{' Before that, it stopped without warning.' if e.get('sudden') else ''}"


def updated(e):
    more = e["count"] - len(e["names"])
    return f"{this(e)} was updated: {', '.join(e['names'])}{f', and {more} more' if more > 0 else ''}."


def settings(e):
    of = f" (change {e['of']})" if e.get("of") else ""
    return f"Settings change {e['number']} by {e['by']}: {e.get('label') or CHANGES[e['change']]}{of}"


EVENTS = {
    "active": lambda e: f"{this(e)} became active.{WHY.get(e.get('why'), lambda _: '')(e)}",
    "internet-down": lambda e: (
        "The DNS services on the internet stopped answering." if e.get("route") else "The internet connection was down."
    ),
    "internet-back": lambda e: f"Internet access worked again{after(e)}.",
    "started": started,
    "stopped": lambda e: (
        f"{this(e)} restarted to finish an update." if e.get("why") == "update" else f"{this(e)} was shut down."
    ),
    "silent": lambda e: f"{this(e)} no longer heard {both(e)}.",
    "answers": lambda e: f"{this(e)} heard {both(e)} again{after(e)}.",
    "fault": lambda e: f"{this(e)} had a problem with {failed([e['what']])}.",
    "fixed": lambda e: f"{this(e)} no longer had a problem with {failed([e['what']])}, after {lasted(e['seconds'])}.",
    "updated": updated,
    "maintenance-on": lambda e: f"{e['by']} started maintenance of router {e['which'].upper()}.",
    "maintenance-off": lambda e: f"{e['by']} ended maintenance of router {e['which'].upper()}.",
    "device-new": lambda e: f"{device(e)} was here for the first time.{place(e)}",
    "device-back": lambda e: f"{device(e)} came back.{place(e)}",
    "device-gone": lambda e: f"{device(e)} was last seen.",
    "attacker": lambda e: (
        f"{device(e)} tried to reach a network of known attackers{f' ({e["to"]})' if e.get('to') else ''}. "
        "The router blocked it."
    ),
    "wrong-codes": lambda e: (
        f"Someone entered the right password of {e['name']}, and then {e['times']} wrong codes. "
        "If that was not you, change the password."
    ),
    "wrong-passwords": lambda e: (
        f"{e['times']} wrong passwords in a row were entered for the account {e['name']}. "
        "If nobody forgot theirs, find out which device tries them."
    ),
    "signed-in": lambda e: (
        f"{e['name']} signed in to the web page "
        f"{f'from {e["address"]}' if e.get('address') else 'through Tailscale or an SSH tunnel'}."
    ),
    "account-new": lambda e: f"{e['by']} made the account {e['name']}.",
    "account-gone": lambda e: f"{e['by']} removed the account {e['name']}.",
    "account-password": lambda e: f"{e['by']} gave {e['name']} a one-time password.",
    "own-password": lambda e: f"{e['name']} changed their password.",
    "recovery-used": lambda e: (
        f"A recovery code of {e['name']} was used. If that was somebody else, change the password and "
        "make new recovery codes."
    ),
    "recovery-new": lambda e: f"{e['name']} made new recovery codes.",
    "second-on": lambda e: f"{e['by']} turned on two-factor sign-in for {e['name']}.",
    "second-off": lambda e: f"{e['by']} turned off two-factor sign-in for {e['name']}.",
    "key-new": lambda e: f"{e['by']} made the monitoring key “{e['name']}”.",
    "key-gone": lambda e: f"{e['by']} removed the monitoring key “{e['name']}”.",
    "blocked": blocked,
    "allowed": lambda e: f"{e['by']} allowed {device(e)} to use the internet again.",
    "settings": settings,
}


def text(event):
    """An event may come from another version, or be damaged. One without words must not take the others with it."""
    try:
        return EVENTS[event["kind"]](event)
    except (KeyError, TypeError, AttributeError, ValueError, OverflowError):
        return event["kind"]
