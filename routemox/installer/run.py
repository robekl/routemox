"""Run commands on this Proxmox host, or on the second one over SSH."""

import contextlib
import json
import os
import platform
import shlex
import signal
import subprocess
import threading
from pathlib import Path

from routemox.installer import facts


def ssh(address, node=None):
    """Hosts of one cluster already trust each other. Proxmox keeps each node's host key in its own file, under the
    node's name (PVE::SSHInfo)."""
    command = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10"]
    known = Path(f"/etc/pve/nodes/{node}/ssh_known_hosts")
    if node and known.exists():
        command += [
            "-o",
            f"HostKeyAlias={node}",
            "-o",
            f"UserKnownHostsFile={known}",
            "-o",
            "GlobalKnownHostsFile=none",
        ]
    return (*command, f"root@{address}")


BEAT_SECONDS = 15
SILENT_SECONDS = 60  # a host that hears nothing for so long, for example because the other host crashed, lets go
# /run and not /run/lock: there, a file that somebody else made first could not be opened (fs.protected_regular)
LOCK, STEPS, BUSY = "/run/routemox-install.lock", "/run/routemox-install.steps", 75
# Prints which host this is, and then `held`, or who else is running this script. Looking needs the lock too: two people
# who look at the same time would both see routers that nobody is changing. After Ctrl+C, a step on another host may
# still go on, so the lock is only free once no step runs there any more (see `run`).
HOLD = f"""echo "$(cat /etc/machine-id)"
exec 8<>{STEPS} 9<>{LOCK} || exit 1
flock -n -E {BUSY} 9 || {{ code=$?; cat {LOCK}; exit $code; }}
flock -n -E {BUSY} 8 || {{ code=$?; echo "a step that still runs, from $(cat {LOCK})"; exit $code; }}
flock -u 8
echo "$0" >{LOCK}
echo held
while read -r -t {SILENT_SECONDS} _; do :; done"""
# Whatever the person's own shell has: with 077, Proxmox makes a folder that the unprivileged container cannot open, and
# `pct create` fails (measured in December 2026).
UMASK = 0o022
ALIVE = ("-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=2")  # ssh notices before the other host lets go


class Busy(Exception):
    """Someone else is running this script for the same host. args: the host, and who it is"""


def apart():
    """In the background of a script, Ctrl+C is not meant for this one. Then its questions must not get it either."""
    return {"start_new_session": signal.getsignal(signal.SIGINT) is not signal.default_int_handler}


def beat(lock):
    with contextlib.suppress(OSError):  # it has ended
        while lock.poll() is None:
            print(file=lock.stdin, flush=True)
            with contextlib.suppress(subprocess.TimeoutExpired):
                lock.wait(BEAT_SECONDS)


class Hosts:
    def __init__(self, alone=False):
        """alone: let nobody else change anything on these hosts until this script ends"""
        self.alone, self.held = alone, []  # (machine, what holds the lock there)
        self.running, self.stopping = {}, False  # {the process of a step: the step}
        self.hold(platform.node().split(".")[0], ())
        here = self.look(())
        self.here = here["node"]
        self.facts = {self.here: here}
        self.prefixes = {self.here: ()}

    def add(self, name):
        """Reach a second host: a node of this cluster, or any address root can sign in to without a password. Returns
        the name it is known by: a host that is known already keeps its first name."""
        if name in self.facts:
            return name
        cluster = self.facts[self.here]["cluster"]
        prefix = ssh(cluster[name], name) if name in cluster else ssh(name)
        self.hold(name, prefix)
        found = self.look(prefix)
        # not the host's name: two separate hosts are often both called pve
        for known, f in self.facts.items():
            if found["machine"] and found["machine"] == f["machine"]:
                return known
        self.facts[name], self.prefixes[name] = found, prefix
        return name

    def hold(self, name, prefix):
        """Before anything is looked at, or what was seen may be old by the time it is used."""
        if not self.alone:
            return
        command = ("bash", "-c", HOLD, f"{platform.node()}, process {os.getpid()}")
        lock = subprocess.Popen(  # noqa: S603
            (prefix[0], *ALIVE, *prefix[1:], shlex.join(command)) if prefix else command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            start_new_session=True,  # Ctrl+C is for the steps, and this must outlast them
        )
        machine, said = lock.stdout.readline().strip(), lock.stdout.readline().strip()
        if said == "held":
            self.held.append((machine, lock))
            threading.Thread(target=beat, args=(lock,), daemon=True).start()
            return
        code = lock.wait()
        if code == BUSY and machine in {m for m, _ in self.held}:
            return  # the same host has two names
        if code == BUSY:
            raise Busy(name, said)
        if prefix or os.geteuid() == 0:
            raise subprocess.CalledProcessError(code, (*prefix, command[0]))
        # not root: `look` finds that out, and nothing is changed

    def look(self, prefix):
        source = Path(facts.__file__).read_bytes()
        done = subprocess.run((*prefix, "python3", "-"), input=source, stdout=subprocess.PIPE, check=True, **apart())
        return json.loads(done.stdout)

    def command(self, host, command):
        # ssh passes one line to the shell at the other end
        prefix = self.prefixes[host]
        return (*prefix, f"umask {UMASK:03o}; {shlex.join(command)}") if prefix else tuple(command)

    def alone_still(self):
        """A lock can end early: a connection broke, or this script was stopped with Ctrl+Z for a while."""
        return all(lock.poll() is None for _, lock in self.held)

    def run(self, step, log):
        command = step.command
        if self.alone:
            if not self.alone_still():
                log.write(b"The lock was lost, so someone else may be changing the same routers now. Start again.\n")
                log.flush()
                return False
            if step.whole or self.prefixes[step.host]:  # these can go on after this script has ended
                # -o: only flock itself keeps it, and not a program that the step leaves running, such as a container
                command = ("flock", "-s", "-o", STEPS, *command)
        # Ctrl+C does not reach it, see `stop`
        with subprocess.Popen(  # noqa: S603
            self.command(step.host, command),
            stdin=subprocess.PIPE if step.stdin is not None else subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            umask=UMASK,
        ) as process:
            self.running[process] = step
            if self.stopping:  # Ctrl+C came while it was being started
                self.end(process)
            try:
                process.communicate(step.stdin)
            finally:
                del self.running[process]
        return process.returncode == 0

    def end(self, process):
        step = self.running.get(process)
        if step and not step.whole:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGINT)  # apt and `routemox handover` tidy up then

    def stop(self):
        """After Ctrl+C: end the steps that run now. Returns those that go on, because they must not be left half done.
        `run` waits for each."""
        self.stopping = True
        for process in list(self.running):
            self.end(process)
        return [step for step in list(self.running.values()) if step.whole]

    def output(self, host, command):
        done = subprocess.run(
            self.command(host, command),
            stdout=subprocess.PIPE,
            check=True,
            stdin=subprocess.DEVNULL,
            umask=UMASK,
            **apart(),
        )
        return done.stdout.decode(errors="replace")
