"""Give running routers the version of Routemox this script came with.

The router that stands by comes first, while the other one works. Then the role moves, once, and the other one follows.
Whatever fails, that router gets its old version back. A new version is only on trial until `finish`: if this script is
cut off, the router goes back by itself (update.sh, guard). Nothing here runs a command except `look`.
"""

import hashlib
import io
import json
import subprocess
import tarfile
from dataclasses import dataclass, field

from routemox import release, setup
from routemox.generate.common import INSIDE
from routemox.handover import ACTIVE, FRESH_SECONDS
from routemox.installer.plan import (
    CARDS,
    PROGRAM,
    SOURCE,
    Problem,
    Step,
    build,
    card,
    folder,
    load_modules,
    look_after,
    program,
    reboot,
    steady,
)
from routemox.link import KEY
from routemox.machine import COMMAND
from routemox.settings import ALWAYS_KEPT, DEFAULTS, ROUTERS

SCRIPT = "routemox/installer/update.sh"
SITE = f"/{setup.SITE}"
HISTORY = "var/lib/routemox/history"
READY_SECONDS = 90  # the DHCP servers need the longest to get in step after a restart


@dataclass(frozen=True)
class Version:
    number: str  # its release number, or nothing if that file is damaged
    build: str
    here: bool = False  # this script's own, which must be copied to the routers. Others are there already

    @property
    def folder(self):
        return folder(self.build)


@dataclass(frozen=True)
class Router:
    host: str
    container: int
    name: str
    router: str | None = None  # a or b; None if it does not answer
    version: str = ""  # its release number, or nothing if that file is damaged. An update repairs it
    build: str = ""  # stands for the content of every file: two versions with one number may still differ
    previous: Version | None = None  # the one that the last update replaced
    trial: bool = False  # an update was cut off, and it has not gone back yet
    routers: int = 1  # how many its settings are for
    link: str = ""  # stands for the key that it shares with the other router
    connected: bool = True  # to the internal networks
    startup: str = ""  # its place in the host's start order, if somebody chose one
    notes: str = ""  # what its summary page in Proxmox shows
    changes: int = 0  # how many its history has. A new router has none until it hears the other one
    hears: bool = False  # the other router told it something just now
    status: dict = field(default_factory=dict)  # what it last said about itself
    site: dict = field(default_factory=dict)  # its settings
    seen: str = ""  # see `Answers` in plan.py
    defaults: dict = field(default_factory=dict)  # what counts there for a setting that is not in the file

    @property
    def active(self):
        return self.status.get("role") == ACTIVE

    def has(self, version):
        return self.build == version.build


def here():
    return release.current(SOURCE / "VERSION")


def mine():
    return Version(here(), build(), here=True)


LOOK = f"""set -e
cat /etc/routemox/live.json
echo "$(head -n 1 {PROGRAM}/VERSION 2>/dev/null || true)"
echo "$(cat {PROGRAM}/BUILD 2>/dev/null || true)"
if [ -L {PROGRAM}-old ]; then echo trial; else echo; fi
echo "$(head -n 1 {PROGRAM}-previous/VERSION 2>/dev/null || true)"
echo "$(cat {PROGRAM}-previous/BUILD 2>/dev/null || true)"
echo "$(sha256sum /{KEY}.pub 2>/dev/null | head -c 64) $(ls /{HISTORY} 2>/dev/null | wc -l)"
{COMMAND} settings
{COMMAND} status
{COMMAND} defaults 2>/dev/null || true"""


def look(hosts, host, guest):
    """Ask a container about itself: everything at once, because each question takes a second or two."""
    about = {"host": host, "container": guest["id"], "name": guest["name"]}
    about |= {k: guest.get(k, "") for k in ("startup", "notes")}
    try:
        said = hosts.output(host, ("pct", "exec", str(guest["id"]), "--", "sh", "-c", LOOK)).split("\n")
        facts, version, found, trial, older, older_build, link, settings, status, partner, defaults = [*said, ""][:11]
        site, mine = json.loads(settings), json.loads(status)["status"] or {}
        *key, changes = link.split()
        if (router := json.loads(facts)["router"]) not in ROUTERS:
            raise ValueError(router)
        return Router(
            **about,
            router=router,
            version=version if known(version) else "",
            build=found,
            trial=bool(trial),
            previous=Version(older if known(older) else "", older_build) if older_build else None,
            routers=site.get("routers") or DEFAULTS["routers"],
            link="".join(key),
            changes=int(changes),
            connected="link_down" not in card(guest.get("cards", {}).get(CARDS[INSIDE], "")),
            hears=hears(mine, partner),
            status=mine,
            site=site,
            seen=hashlib.sha256(f"{settings}\n".encode()).hexdigest(),
            defaults=json.loads(defaults or "{}"),
        )
    except (subprocess.CalledProcessError, ValueError, KeyError):
        return Router(**about)


def hears(mine, line):
    """Did the other router say something just before this one last wrote down its own state? line: what `routemox
    status` prints about it"""
    try:
        return mine["at"] - json.loads(line)["partner"]["at"] <= FRESH_SECONDS
    except (ValueError, KeyError, TypeError):  # nothing since this router started
        return False


def known(version):
    try:
        return bool(release.parts(version))
    except ValueError:
        return False


def common(found):
    """The versions to choose from: every router has them, in use or kept, and not all of them use them already."""
    kept = [{v.build: v for v in (Version(r.version, r.build), r.previous) if v and v.build} for r in found]
    return [v for b, v in kept[0].items() if all(b in k for k in kept) and not all(r.build == b for r in found)]


def before(found):
    """The version to go back to, or None. There are two only if a change between two versions that both routers have
    stopped halfway. The router that changed first is then the active one, and works, so that change is finished."""
    both = common(found)
    return next((v for v in both if any(r.active and r.build == v.build for r in found)), both[0] if both else None)


def new_defaults(site, old, new):
    """What another version changes for these settings although nobody chose it: [(where, before, after)]. None
    stands for a setting that this version does not have. old, new: the two tables of defaults."""
    if not old or not new:
        return []  # one of them cannot say

    def left_out(values, way):
        """Does this setting say nothing at some place?"""
        step, *rest = way
        if step in ("*", "[]"):
            each = values.values() if isinstance(values, dict) else values or ()
            return any(left_out(v, rest) for v in each)
        inner = (values or {}).get(step)
        return left_out(inner, rest) if rest else inner is None

    return [
        (at, old.get(at), new.get(at))
        for at in dict.fromkeys([*new, *old])
        if at not in ALWAYS_KEPT and old.get(at) != new.get(at) and left_out(site, at.replace("[]", ".[]").split("."))
    ]


def of_one(r, back=False):
    """What speaks against giving this router another version, whatever the other one does."""
    if r.trial:
        return [Problem(r.name, "on-trial")]
    out = []
    if not back and r.version and release.parts(r.version) > release.parts(here()):
        out.append(Problem(r.name, "newer-there", r.version))
    if r.status.get("unconfirmed"):
        out.append(Problem(r.name, "unconfirmed"))
    if r.status.get("held"):
        out.append(Problem(r.name, "in-maintenance"))
    if r.status.get("failed"):
        out.append(Problem(r.name, "failing", ", ".join(r.status["failed"]), stops=False))
    return out


def half_pair(found):
    """Both routers are there, but adding the second one was cut off before the first one learned of it: that one is on
    its own by its settings, or it still has the key that it shared with a router that is gone."""
    if sorted(r.router or "" for r in found) != list(ROUTERS):
        return []
    a, b = sorted(found, key=lambda r: r.router)
    if a.routers == 1:  # only router a can be on its own
        new = [b]
    elif not a.link or not b.link or a.link == b.link:
        return []
    else:
        new = [r for r in (a, b) if not r.connected]
        if len(new) != 1:
            new = [r for r in (a, b) if not r.changes]
    if len(new) != 1:
        return [Problem("routers", "other-key")]  # they could never tell each other anything
    return [Problem(r.name, "half-pair", f"on {r.host}: pct destroy {r.container} --force") for r in new]


def problems(found, back=False, alone=False):
    """Why these routers cannot be updated now, or go back, or what the person should know first. alone: the other
    router may be off."""
    answer = [r for r in found if r.router]
    if len(answer) < len(found) and not (alone and answer):
        return [Problem(r.name, "one-silent" if answer else "not-running") for r in found if not r.router]
    found = answer
    if len({r.router for r in found}) < len(found):
        return [Problem("routers", "same-router", found[0].router)]
    if half := half_pair(found):
        return half
    if len(found) < max(r.routers for r in found):
        if not alone:
            return [Problem("routers", "other-needed")]
        if found[0].hears:  # it would take over during the restart, and this one could not show that it works
            return [Problem("routers", "other-runs")]
    if any(r.trial for r in found):
        return [p for r in found if r.trial for p in of_one(r)]
    out = [p for r in found for p in of_one(r, back)]
    active = [r for r in found if r.active]
    if len(active) != 1:
        out.append(Problem("routers", "not-one-active"))
    elif not active[0].status.get("internet"):
        out.append(Problem(active[0].name, "no-internet", stops=False))
    return out


# ---- the commands


def files():
    """The new version as a tar file, to be unpacked next to the old one."""
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w") as tar:
        for path, (content, mode) in program().items():
            info = tarfile.TarInfo(path)
            info.size, info.mode = len(content), mode
            tar.addfile(info, io.BytesIO(content))
    return data.getvalue()


def inside(r, title, *command, stdin=None, lane=""):
    return Step(r.host, f"Router {r.router}: {title}", ("pct", "exec", str(r.container), "--", *command), stdin, lane)


def prepare(r, to):
    """Changes nothing that is in use."""
    new = to.folder
    # `look` has seen neither a trial nor this version in use. If one of them is there now, someone else is changing
    # this router. The version in use is only written over, without removing it first, if its BUILD is damaged
    unpack = f"""if [ -L {PROGRAM}-old ]; then echo "another update is under way"; exit 1; fi
if [ "$(readlink {PROGRAM})" = {new} ]; then
  if [ "$(cat {new}/BUILD)" = {to.build} ]; then echo "someone else has just updated this router"; exit 1; fi
else
  if [ -d {new} ]; then rm -r {new}; fi
  mkdir {new}
fi && tar -xf - -C {new}"""
    copy = [inside(r, "copy the new version", "sh", "-c", unpack, stdin=files(), lane=r.router)] if to.here else []
    return [
        *copy,
        inside(r, "install packages it needs", "sh", f"{new}/routemox/installer/packages.sh", "missing", lane=r.router),
        inside(r, "does it understand the settings?", *asked(to, "check", SITE), lane=r.router),
    ]


def asked(version, *words):
    """A question to a version that is in the container, but not in use."""
    return "sh", "-c", f'PYTHONPATH={version.folder} exec python3 -P -B -m routemox "$@"', "sh", *words


def reads(version, site):
    """Does it understand this settings file? See `understood`."""
    line = f'PYTHONPATH={version.folder} python3 -P -B -m routemox check "$1"; echo "$?"'
    return "sh", "-c", line, "sh", site


def understood(said):
    """The answer: yes, no, or None if something else went wrong."""
    lines = said.split()
    return {"0": True, "REFUSED": False}.get(lines[0]) if lines else None


def kept_settings(version):
    """The settings from when this version was replaced."""
    return f"{version.folder}/site.yaml"


def old_settings(r, to, alone=False):
    """On the active router, which gives them to the other one too. A change like any other, so it is in the history.
    alone: the other one is off, which would otherwise be a reason to refuse"""
    use = f'{COMMAND} restore {kept_settings(to)}{" --anyway" if alone else ""} --label "$1" && {COMMAND} confirm'
    return [inside(r, "use the settings of that version", "sh", "-c", use, "sh", f"Back to version {to.number}")]


def restart(r):
    return [
        Step(r.host, f"Router {r.router}: restart", ("sh", "-c", reboot(r.container)), whole=True),
        inside(r, "wait until every service runs", "sh", "-c", steady(COMMAND)),
    ]


def on_host(r):
    more = look_after(r)
    return [Step(r.host, f"Router {r.router}: start order and notes on its host", more)] if more else []


def renew(r, to):
    new = to.folder
    return [
        inside(r, f"put version {to.number} in place", "sh", f"{new}/{SCRIPT}", "use", new, r.router),
        Step(r.host, f"Router {r.router}: what its host does at each start", ("sh", "-c", load_modules(r.container))),
        *on_host(r),
        *restart(r),
    ]


def back(r):
    """What it had before, with that version's own script. Without a trial, everything is as it was."""
    script = f"if [ -L {PROGRAM}-old ]; then exec sh {PROGRAM}-old/{SCRIPT} back; fi"
    return [inside(r, "give it back the version it had", "sh", "-c", script), *restart(r), *finish(r)]


def finish(r, to=None):
    """to: the version that must be in place. Without it, whichever is."""
    return [inside(r, "keep this version", "sh", f"{PROGRAM}/{SCRIPT}", "finish", *([to.folder] if to else []))]


def wake(r):
    """For a router on trial: whatever happened, something must be there to end it. Does nothing if it runs already."""
    guard = ("systemctl", "start", "--no-block", setup.GUARD)
    return [inside(r, "go back when the time is up", *guard)]


def move(old, new):
    """From the active router, as soon as it finds the other one ready. If the other one does not take over, this one
    takes everything back by itself, and is not asked again."""
    script = (
        f"for i in $(seq {READY_SECONDS}); do said=$({COMMAND} handover); "
        'case "$said" in MOVED*) exit 0;; TAKEN-BACK*) break;; esac; sleep 1; done; echo "$said"; exit 1'
    )
    return [inside(old, f"hand over to router {new.router}", "sh", "-c", script)]


def move_back(new, old):
    """Without the internet, it may have done so by itself already."""
    script = (
        f'said=$({COMMAND} handover --anyway); echo "$said"; case "$said" in MOVED*|*not-active*) exit 0;; esac; exit 1'
    )
    return [inside(new, f"hand back to router {old.router}", "sh", "-c", script)]


def wait(r, what):
    title = {
        "internet": "does this router have internet access?",
        "standby": "could the other router take over again?",
    }[what]
    return [inside(r, title, COMMAND, "wait", what)]


def carry_out(found, carry, to):
    """Give them the version `to`: this one, or an older one that they have kept.

    carry: does these steps, and says whether all of them worked. Returns "done", "failed" (every router has the version
    it had), "half" (one has the version `to` and works, the other one does not) or "stuck" (one could not get its
    version back; the router tries again by itself)."""
    todo = [r for r in found if not r.has(to)]
    kept = [r for r in found if r.has(to)]  # what they have stays

    def undo(r):
        if r not in kept and not carry(back(r)):
            return "stuck"
        return "half" if kept else "failed"

    if not carry([s for r in todo for s in prepare(r, to)]):
        return "half" if kept else "failed"
    online = any(r.active and r.status.get("internet") for r in found)

    if len(found) == 1:
        (only,) = found
        good = carry(renew(only, to)) and (not online or carry(wait(only, "internet"))) and carry(finish(only, to))
        return "done" if good else undo(only)

    idle, active = sorted(found, key=lambda r: r.active)
    if idle in todo and not carry(renew(idle, to)):
        return undo(idle)
    if active in todo:
        if not carry(move(active, idle)):
            return undo(idle)
        # From here on nothing depends on the old version of this router. So only one router is on trial at a time.
        if (online and not carry(wait(idle, "internet"))) or (idle in todo and not carry(finish(idle, to))):
            carry(move_back(idle, active))  # if that fails, its restart moves the role
            return undo(idle)
        kept = [idle]
        if not carry(renew(active, to)):
            return undo(active)
        idle, active = active, idle
    return "done" if carry(wait(active, "standby")) and carry(finish(idle, to)) else undo(idle)
