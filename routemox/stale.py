"""After an update, a program that runs goes on with the files that were replaced, such as an old OpenSSL. This finds
the services that do. See "Restarting after updates" in docs/reference/failover.md."""

import re
from pathlib import Path

PROC = Path("/proc")
DPKG = Path("/var/lib/dpkg")
LOCKS = Path("/proc/locks")
TRIAL = Path("/opt/routemox-old")  # there while a new version of Routemox is on trial (installer/update.sh)
SESSION = "routemox-ssh@"  # each session is a unit of its own, see "SSH for people" in docs/reference/remote-access.md
LOOK_SECONDS = 60
SETTLED_SECONDS = 120  # without a change by dpkg: an update in several steps is finished
CALM_SECONDS = 120  # as long must everything else be well; an update of Routemox takes over an idle router sooner


def services(proc=PROC):
    """The units with a process that uses a file from /usr that is gone. dpkg replaces a file by a new one, and the
    kernel marks the old one as deleted (proc_pid_maps(5))."""
    found = set()
    for folder in proc.glob("[0-9]*"):
        try:
            if re.search(r" /usr/.* \(deleted\)$", (folder / "maps").read_text(), re.M):
                found.add(unit((folder / "cgroup").read_text()))
        except OSError:
            continue  # it has just ended
    return sorted(found - {None})


def unit(cgroup):
    """ "0::/system.slice/unbound.service" is unbound. A login by hand is not a service, nor is an SSH session."""
    path = cgroup.strip().rpartition("::")[2]
    if path == "/init.scope":
        return "systemd"
    names = re.findall(r"/([^/]+)\.service(?=/|$)", path)
    return names[0] if names and not path.startswith("/user.slice/") and not names[0].startswith(SESSION) else None


def updated(dpkg=DPKG):
    """When the last package was installed, or None."""
    try:
        return (dpkg / "status").stat().st_mtime
    except OSError:
        return None


def settled(now, dpkg=DPKG, trial=TRIAL, locks=LOCKS):
    """Is no update being installed right now? dpkg writes its status file only at the end of a run. Until then, there
    are steps in "updates". And apt and dpkg hold their locks, also while they wait for an answer (dpkg 1.22,
    dbmodify.c)."""
    at = updated(dpkg)
    if at is None or now - at < SETTLED_SECONDS or trial.exists() or any((dpkg / "updates").glob("[0-9]*")):
        return False
    try:
        held = {line.split()[-3].rpartition(":")[2] for line in locks.read_text().splitlines() if " POSIX " in line}
        return held.isdisjoint(str(f.stat().st_ino) for f in (dpkg / "lock-frontend", dpkg / "lock") if f.exists())
    except OSError:
        return False  # nobody knows
