"""Running commands, and reading and writing small files.

A power cut leaves either the old file or the new one, never half of one."""

import json
import os
import subprocess
from pathlib import Path

COMMAND = "/usr/local/sbin/routemox"  # this program's own, inside a container
NOTE = "NOTE: "  # the install script shows a line of a container that begins so
TOOK_TOO_LONG = 124  # as timeout(1) says it


def run(*command, seconds=30, given=None):
    """A command that hangs counts as one that failed, so that whatever comes after it still happens."""
    try:
        return subprocess.run(  # noqa: S603
            command, input=given, capture_output=True, text=True, check=False, timeout=seconds
        )
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(command, TOOK_TOO_LONG, "", "took too long")


NUMBER = Path("/dev/container-number")


def container(file=NUMBER):
    """The number that Proxmox gave this container, or None. The host writes it at every start, see `at_start` in
    installer/plan.py. Inside a container, only the name of its disk may show it, and not with every storage."""
    try:
        return int(file.read_text())
    except (OSError, ValueError):
        return None


def read_json(path, default):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return default


def write(path, data, mode=0o644):
    """The new file is complete, and has its final permissions, before it takes the old one's place."""
    path.parent.mkdir(parents=True, exist_ok=True)
    new = path.with_name(path.name + ".new")
    new.unlink(missing_ok=True)
    try:
        with os.fdopen(os.open(new, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode), "wb") as file:
            file.write(data)
            os.fchmod(file.fileno(), mode)
            file.flush()
            os.fsync(file.fileno())
        replace(new, path)
    except OSError:
        new.unlink(missing_ok=True)  # half a file on a full disk would keep it full
        raise


def replace(new, path):
    new.replace(path)
    _sync_folder(path)


def remove(path):
    path.unlink(missing_ok=True)
    _sync_folder(path)


def _sync_folder(path):
    """Without this, a power cut can bring back the old file, or one that was removed (fsync(2))."""
    folder = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(folder)
    finally:
        os.close(folder)


def write_private(path, data):
    write(path, data, 0o600)


def forget_times(root, start):
    """The private files whose names begin so count as made here, not as uploaded (`private` in change.py). For what
    stands in for a real one: it must not win over that one on the other router, if this router had it before."""
    file = root / "var/lib/routemox/private.json"
    known = {name: at for name, at in read_json(file, {}).items() if not name.startswith(start)}
    write(file, json.dumps(known).encode())
