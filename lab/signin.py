"""SSH to the lab routers: who gets in, from where, and what happens to a session. About 1 minute.

  python3 -B lab/signin.py                  OTHER=HOST before it if router b is on another host

Run on the Proxmox host. Each line starts with OK or FAILED. At the end, the settings are as before.
"""

import subprocess
import sys
import time

import changes
from changes import inside, keep, say, settings, state, until
from drill import pct
from names import ACTIVE, COMMAND, GUEST, GUEST_GATEWAY, HOME, HOME_GATEWAY, HOME_NET, ROUTERS

FOLDER = "/root/rmx-signin"
UNITS = ("systemctl", "list-units", "--no-legend", "routemox-ssh@*")


def ssh(address, *command, key="mine", ct=HOME, code=None):
    """What the command printed, or what ssh said and its code. One name for every address, so that a second host key is
    noticed. code: run this inside instead of ssh."""
    options = ("BatchMode=yes", "ConnectTimeout=4", "StrictHostKeyChecking=accept-new", "HostKeyAlias=routemox")
    known = f"UserKnownHostsFile={FOLDER}/known"
    given = [w for o in (*options, known, "IdentitiesOnly=yes") for w in ("-o", o)]
    return pct("exec", ct, code or "ssh", *given, "-i", f"{FOLDER}/{key}", f"root@{address}", *command)


def ran(*words, **more):
    done = subprocess.run(ssh(*words, **more), capture_output=True, text=True, check=False, stdin=subprocess.DEVNULL)
    return done.returncode, (done.stdout + done.stderr).strip()


def main():
    here = next((r for r in ROUTERS if state(r).get("role") == ACTIVE), None)
    say(here is not None, f"router {here} is active")
    before = inside(ROUTERS[here], COMMAND, "history").splitlines()[-1].split()[0]
    for ct in (HOME, GUEST):
        make = " && ".join(f"ssh-keygen -q -t ed25519 -N '' -f {FOLDER}/{name}" for name in ("mine", "other"))
        inside(ct, "sh", "-c", f"mkdir -p {FOLDER} && {make}")
    key, guest = (inside(ct, "cat", f"{FOLDER}/mine.pub").strip() for ct in (HOME, GUEST))
    now = settings(here)
    home = {**now["networks"]["home"], "ssh": True}
    # the guest's key would be accepted, but not from the guest network
    on = {**now, "networks": {**now["networks"], "home": home}, "ssh": {"enabled": True, "keys": [key, guest]}}
    try:
        said = keep(here, on, "ssh")
        say("OK" in said or "KEPT" in said, f"SSH is on: {said.split()[:2]}")
        own = {r: f"{HOME_NET}.{n}" for r, n in (("a", 2), ("b", 3)) if r in ROUTERS}
        for address, router in ((HOME_GATEWAY, here), *((a, r) for r, a in own.items())):
            code, out = ran(address, "hostname")
            # behind it, ssh says once that it now knows the host key
            say((code, out.splitlines()[:1]) == (0, [f"routemox-{router}"]), f"{address} is router {router}: {out}")
        code, out = ran(HOME_GATEWAY, COMMAND, "status")
        say(code == 0 and '"role"' in out, "a command of Routemox works")
        code, out = ran(HOME_GATEWAY, "true", key="other")
        say(code == 255 and "(publickey)" in out, f"another key gets nothing, and no password is asked for: {out}")
        code, out = ran(GUEST_GATEWAY, "true", ct=GUEST)
        say(code == 255 and "(publickey)" not in out, f"the guest network does not get that far: {out}")
        file = ssh(f"{HOME_GATEWAY}:/etc/hostname", f"{FOLDER}/copied", code="scp")
        copy = subprocess.run(file, capture_output=True, text=True, check=False)
        say(copy.returncode == 0, f"a file can be copied {copy.stderr.strip()}")
        say(until(5, lambda: not inside(ROUTERS[here], *UNITS).strip()), "nothing runs while nobody is connected")

        session = subprocess.Popen(ssh(HOME_GATEWAY, "sleep 25; echo still here"), stdout=subprocess.PIPE, text=True)
        until(5, lambda: inside(ROUTERS[here], *UNITS).strip())
        unit = inside(ROUTERS[here], *UNITS).split()[0]
        used = inside(ROUTERS[here], "systemctl", "show", "--value", "-p", "MemoryCurrent", unit)
        print(f"   one session uses {int(used) / 1048576:.1f} MB")
        # like a long update in tmux when the Wi-Fi is lost
        ran(HOME_GATEWAY, "nohup setsid sleep 97 >/dev/null 2>&1 </dev/null & exit")
        time.sleep(3)
        left = inside(ROUTERS[here], "pgrep", "-x", "-f", "sleep 97").strip()
        say(left.isdigit(), "a program in the background goes on after the connection")
        inside(ROUTERS[here], "kill", left)
        keep(here, {**on, "ssh": {**on["ssh"], "keys": [guest]}}, "key gone")
        say(ran(HOME_GATEWAY, "true")[0] == 255, "a removed key is refused at once")
        keep(here, {**on, "ssh": {**on["ssh"], "enabled": False}}, "ssh off")
        code, out = ran(HOME_GATEWAY, "true")
        say(code == 255 and "(publickey)" not in out, f"after turning it off, nobody answers: {out}")
        say("still here" in session.communicate(timeout=60)[0], "the open session went on")
        keep(here, on, "ssh again")
        session = subprocess.Popen(ssh(HOME_GATEWAY, "sleep 40; echo still here"), stdout=subprocess.PIPE, text=True)
        say(until(5, lambda: inside(ROUTERS[here], *UNITS).strip()), "there is a session")
        inside(ROUTERS[here], "systemctl", "stop", "routemox-ssh@*")
        say("still here" not in session.communicate(timeout=20)[0], "all sessions can be ended")
    finally:
        inside(ROUTERS[here], COMMAND, "back", before)
        inside(ROUTERS[here], COMMAND, "confirm")
        say("ssh" not in settings(here) or not settings(here)["ssh"].get("enabled"), "the settings are as before")
        for ct in (HOME, GUEST):
            inside(ct, "sh", "-c", f"rm -f {FOLDER}/*; rmdir {FOLDER}")
        time.sleep(1)
    keys = {r: inside(ct, "sha256sum", "/etc/routemox/ssh/host-key").split()[0] for r, ct in ROUTERS.items()}
    say(len(set(keys.values())) == 1 and len(keys["a"]) == 64, "both routers have the same host key")
    return 1 if changes.failed else 0


if __name__ == "__main__":
    sys.exit(main())
