"""A copy of the settings on another machine, over SFTP, after each confirmed change.

The active router sends one file for each entry of the history, with a name made from that entry. So sending one twice
does no harm, and nothing has to be renamed or deleted there. If the other machine is off, all missed ones follow later.
The copy is the same as the backup that people can download: no passwords and no private keys.

Both routers have the same key for this, like the host key (see `PRIVATE` in change.py). The key of the other machine
stands in the settings, because somebody has compared its fingerprint, and nothing else is accepted.
"""

import json
import re
import tempfile
from pathlib import Path

from routemox import public_keys
from routemox.machine import read_json, run, write

KEY = "backup/key"  # below /etc/routemox
NAME = "backup.json"
# What this key may do on the other machine: neither read, nor delete, nor rename (sftp-server(8), -p). It has to be
# able to write, and SFTP has no request that only makes new files. So it can empty an older copy, and it could replace
# the line for authorized_keys by one that allows everything, unless that file and its folder belong to root.
ALLOWED = ("open", "close", "write", "stat", "lstat", "fstat", "realpath", "mkdir", "limits")
SECONDS = 60  # for one attempt
TRY_AGAIN_SECONDS = (60, 300, 1800, 3600)  # after it failed once, twice, or more often
TELL_AFTER = 3  # attempts; a NAS may be restarting
KINDS = ("ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa")  # in this order
LONGEST = 200  # characters of what the other machine said

WORDS = {
    "no-answer": "The other machine does not answer.",
    "other-key": "The other machine has another key than the one that was confirmed. If you installed it anew, show "
    "its fingerprint again and compare it. Otherwise it may be a different machine.",
    "refused": "The other machine does not let this router sign in. Is the line for authorized_keys there, for this "
    "user?",
    "not-written": "The other machine did not accept the file. Is there room, and may this user write into the folder?",
}


def authorized(public):
    """The line for ~/.ssh/authorized_keys on the other machine. public: the content of the key's .pub file"""
    kind, data, comment = public_keys.read(public)
    return f'restrict,command="internal-sftp -p {",".join(ALLOWED)}" {kind} {data} {comment}'.strip()


def scan(host, port, run=run):
    """The key that this machine shows, as "type key", or None. It must be compared by somebody before it counts."""
    kinds = ",".join(sorted({k.split("-sha2")[0].removeprefix("ssh-") for k in KINDS}))
    done = run("ssh-keyscan", "-T", "5", "-p", str(port), "-t", kinds, host)
    found = {}
    for line in done.stdout.splitlines():
        words = line.split()
        if len(words) == 3 and not line.startswith("#"):
            found.setdefault(words[1], f"{words[1]} {words[2]}")
    return next((found[kind] for kind in KINDS if kind in found and public_keys.identity(found[kind])), None)


def file_name(entry):
    """Sorted by name, they are in the order of the changes. The time has milliseconds: two routers that were changed
    apart may each have a change with the same number."""
    return f"routemox-{entry.number:06}-{re.sub(r'[^0-9]', '', entry.at)[:17]}.yaml"


def content(entry):
    return f"# Routemox backup, change {entry.number} of {entry.at} by {json.dumps(entry.by)}\n{entry.settings}"


def send(backup, folder, entries, run=run, seconds=SECONDS, memory=None):
    """backup: the settings. folder: /etc/routemox. Returns (None, "") or (what is wrong, what was said).
    memory: a folder that is not on the disk, which may be full."""
    with tempfile.TemporaryDirectory(prefix="backup-", dir=memory) as temporary:
        here = Path(temporary)
        at = f"[{backup.host}]:{backup.port}" if backup.port != 22 else backup.host
        (here / "known_hosts").write_text(f"{at} {backup.host_key}\n")
        # Every name below is made of letters, digits, dots, dashes and slashes only. In such a list of commands, a line
        # break would begin a new one, and an exclamation mark would run a program here (sftp(1)).
        parts = Path(backup.folder).parts
        lines = [f'-mkdir "{Path(*parts[: i + 1])}"' for i in range(len(parts))]  # with a dash: it may be there already
        for e in entries:
            (here / file_name(e)).write_text(content(e))
            lines.append(f'put "{here / file_name(e)}" "{backup.folder}/{file_name(e)}"')
        options = {
            "BatchMode": "yes",
            "ConnectTimeout": "10",
            "ServerAliveInterval": "5",
            "IdentitiesOnly": "yes",
            "StrictHostKeyChecking": "yes",
            "UserKnownHostsFile": str(here / "known_hosts"),
            "GlobalKnownHostsFile": "none",
            # or ssh may ask for another kind of key than the one that was compared
            "HostKeyAlgorithms": algorithms(backup.host_key.split()[0]),
            "LogLevel": "ERROR",
        }
        given = [word for name, value in options.items() for word in ("-o", f"{name}={value}")]
        to = f"{backup.user}@{f'[{backup.host}]' if ':' in backup.host else backup.host}"
        command = ("sftp", "-F", "none", "-b", "-", "-P", str(backup.port), "-i", str(folder / KEY), *given, to)
        done = run(*command, seconds=seconds, given="\n".join(lines) + "\n")
    said = " ".join(done.stderr.split())[-LONGEST:]
    return (None, "") if done.returncode == 0 else (problem(done.stderr), said)


def algorithms(kind):
    """The signatures for this type of key. An RSA key has several, and not the oldest one (RFC 8332)."""
    return "rsa-sha2-512,rsa-sha2-256" if kind == "ssh-rsa" else kind


def problem(said):
    """OpenSSH has one code for everything, so this is all there is. What does not fit is a connection that failed."""
    if re.search(r"host key|REMOTE HOST IDENTIFICATION", said, re.I):
        return "other-key"
    if re.search(r"permission denied \(|too many authentication failures", said, re.I):
        return "refused"
    if re.search(r"dest open|write remote|remote (open|setstat)|failure|no space|quota|permission denied", said, re.I):
        return "not-written"
    return "no-answer"


# ---- what was sent


class Offsite:
    """The keyword arguments are replaced in tests."""

    def __init__(self, changes, *, run=None, clock=None):
        self.changes, self.run, self.clock = changes, run or changes.run, clock or changes.clock
        self.files = changes.running / NAME, changes.kept / NAME

    @staticmethod
    def target(backup):
        return f"{backup.user}@{backup.host}:{backup.port}/{backup.folder}"

    def known(self, backup):
        """What was written down for this place. With a full disk, the newest is only in memory."""
        found = (read_json(file, {}) for file in self.files)
        return next((f for f in found if isinstance(f, dict) and f.get("to") == self.target(backup)), None)

    def keep(self, state):
        memory, disk = self.files
        try:
            write(disk, json.dumps(state).encode())
            memory.unlink(missing_ok=True)
        except OSError:
            write(memory, json.dumps(state).encode())

    def state(self, backup):
        """sent: the ids of the entries that are there. For a new place, only the newest settings are needed."""
        if known := self.known(backup):
            return known
        old = self.changes.history.ids()
        newest = self.changes.history.newest()
        return {"to": self.target(backup), "sent": [i for i in old if not newest or i != newest.id], "tries": 0}

    def missing(self, backup):
        """The entries that are not there yet, the oldest first"""
        sent = set(self.state(backup)["sent"])
        return [e for e in self.changes.history.entries() if e.id not in sent]

    def send(self, again=False, seconds=SECONDS):
        """Send what is missing. again: also the newest one if it was sent already. Returns the state afterward."""
        backup = self.changes.site().backup
        state, entries = self.state(backup), self.missing(backup)
        if again and not entries:
            entries = self.changes.history.entries()[-1:]
        if not entries:
            return state
        wrong, said = send(backup, self.changes.folder, entries, self.run, seconds, self.changes.running)
        now = self.clock()
        if wrong:
            state |= {"problem": wrong, "said": said, "tries": state.get("tries", 0) + 1, "tried": now}
            state["newest"] = self.changes.history.ids()[-1]
            # also one that was sent before and could not be sent again: until it works, it is tried and told
            state["sent"] = [i for i in state["sent"] if i not in {e.id for e in entries}]
        else:
            there = set(self.changes.history.ids())
            sent = [i for i in dict.fromkeys([*state["sent"], *(e.id for e in entries)]) if i in there]
            state = {"to": state["to"], "sent": sent, "tries": 0, "at": now, "file": file_name(entries[-1])}
        self.keep(state)
        # also if it failed, or after a failover the other router would not know what is missing
        if self.changes.site().pair:
            try:
                self.changes.partner("backed-up", {k: state[k] for k in ("to", "sent", "at", "file") if k in state})
            except OSError:
                pass  # it may send them once more after a failover, under the same names
        return state

    def hear(self, given):
        """The other router has sent these."""
        backup = self.changes.site().backup
        if not backup or given.get("to") != self.target(backup) or not isinstance(given.get("sent"), list):
            return
        known = self.known(backup) or {"sent": []}
        # what the history no longer has is forgotten; what the other router names may only come with the next catch-up
        there = set(self.changes.history.ids())
        mine = [i for i in known["sent"] if i in there]
        sent = [i for i in dict.fromkeys([*mine, *given["sent"]]) if isinstance(i, str)]
        self.keep({**given, "sent": sent, "tries": 0})


def due(backup, state, ids, now):
    """Is it time for an attempt?"""
    if not backup or not set(ids) - set(state["sent"]):
        return False
    if not state.get("tries") or state.get("newest") != ids[-1]:
        return True  # a new change is tried at once: it may be the one that repairs this
    wait = TRY_AGAIN_SECONDS[min(state["tries"], len(TRY_AGAIN_SECONDS)) - 1]
    return not 0 <= now - state.get("tried", 0) < wait
