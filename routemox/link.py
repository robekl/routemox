"""How one router asks the other one something about settings: SSH over the link between them.

Both hold the same key, made by the install script. It proves to each that the other one is the real partner, and it can
run only `routemox answer`, nothing else (authorized_keys "command" and "restrict", sshd(8)).
"""

import json
import os
import subprocess
import sys
from pathlib import Path

from routemox.machine import COMMAND, write, write_private
from routemox.settings import other

FOLDER = "etc/routemox/link"
KEY = f"{FOLDER}/key"
ANSWER = f"{COMMAND} answer"
VERBS = (
    *("history", "entries", "file", "try", "wait", "keep", "drop"),
    *(
        "list",
        "attackers",
        "tailscale",
        "blocked",
        "force",
        "backed-up",
        "decided",
        "named",
        "keys-used",
        "seen",
        "attempts",
    ),
)
SECONDS = 90  # trying settings takes the longest: about 10 seconds


class Unreachable(OSError):
    """The other router did not answer, or did not carry out what it was asked."""


def command(address, verb):
    options = {
        "BatchMode": "yes",
        "ConnectTimeout": "3",
        "ServerAliveInterval": "3",
        "IdentitiesOnly": "yes",
        "StrictHostKeyChecking": "yes",
        "UserKnownHostsFile": f"/{FOLDER}/known_hosts",
        "GlobalKnownHostsFile": "none",
        "LogLevel": "ERROR",
    }
    given = [word for name, value in options.items() for word in ("-o", f"{name}={value}")]
    return ("ssh", "-F", "none", "-i", f"/{KEY}", *given, f"root@{address}", verb)


def ask(router, site, verb, given=None):
    if not site.pair:
        raise Unreachable("no other router")
    asked = command(site.sync_address(other(router)), verb)
    try:
        done = subprocess.run(  # noqa: S603
            asked, input=json.dumps(given or {}), capture_output=True, text=True, check=False, timeout=SECONDS
        )
        if done.returncode == 0:
            return json.loads(done.stdout)
        raise Unreachable(done.stderr.strip()[-300:])
    except (subprocess.TimeoutExpired, ValueError) as error:
        raise Unreachable(type(error).__name__) from error


def answer(changes):
    """The only thing the other router's key can run."""
    words = os.environ.get("SSH_ORIGINAL_COMMAND", "").split()
    if len(words) != 1 or words[0] not in VERBS:
        raise ValueError(words)
    print(json.dumps(changes.answer(words[0], json.load(sys.stdin))))


def set_up(root=Path("/")):
    """Accept the shared key in both directions. Without one there is nothing to accept."""
    public = root / f"{KEY}.pub"
    if not public.is_file():
        return
    kind, data = public.read_text().split()[:2]
    write_private(root / KEY, (root / KEY).read_bytes())  # sshd and ssh refuse a key others can read
    write(root / FOLDER / "authorized_keys", f'restrict,command="{ANSWER}" {kind} {data}\n'.encode())
    write(root / FOLDER / "known_hosts", f"* {kind} {data}\n".encode())
