"""Update both routers with ./install update while a device keeps using the internet. 30 to 230 s for each test.

  python3 -B lab/update.py OTHER good       a new version that works
  python3 -B lab/update.py OTHER outdated   the same, while the active router uses a library that was replaced
  python3 -B lab/update.py OTHER start      one in which a service does not start
  python3 -B lab/update.py OTHER internet   one that does not get onto the internet
  python3 -B lab/update.py OTHER settings   one that does not understand the settings
  python3 -B lab/update.py OTHER cut        one that works, but the script is killed halfway
  python3 -B lab/update.py OTHER back       one that works, and then back to the version before
  python3 -B lab/update.py OTHER unknown    the same, after using a setting that the version before does not know

Run on the Proxmox host with router a; OTHER has router b. The new version is a changed copy of this folder. Each line
starts with OK or FAILED.
"""

import base64
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import cables  # noqa: E402
import outdated  # noqa: E402
from cables import Lab, Traffic, say  # noqa: E402
from drill import PROVIDER, ROUTERS, SERVER  # noqa: E402
from names import COMMAND, IDLE, OURS  # noqa: E402

HERE = Path(__file__).resolve().parents[1]
BREAK = {  # file, what is there, what it becomes
    "start": (
        "routemox/control.py",
        'if __name__ == "__main__":',
        'if __name__ == "__main__":\n    raise SystemExit(1)',
    ),
    "internet": ("routemox/generate/network.py", "'ipv6' if fixed else 'yes'", "'ipv6' if fixed else 'no'"),
    "settings": ("routemox/settings.py", "def load(text):", "def load(text):\n    raise SettingsError([])"),
    "unknown": ("routemox/settings.py", '"dns", {"upstream", ', '"dns", {"lab", "upstream", '),
}
WORKS = ("good", "outdated", "back", "unknown")
SECONDS = {
    "good": 105,
    "outdated": 105,
    "start": 230,
    "internet": 130,
    "settings": 30,
    "cut": 330,
    "back": 210,
    "unknown": 230,
}
GUARD = "/etc/systemd/system/routemox-guard.service.d"  # for the test "cut": 150 seconds instead of 10 minutes


def cut(lab, command, before):
    """Kill the script once the role has moved to the updated router. Nothing is said to the routers."""
    for r in ROUTERS:
        lab.inside(
            r, f'mkdir -p {GUARD}; printf "[Service]\\nEnvironment=ROUTEMOX_GUARD_SECONDS=150\\n" >{GUARD}/lab.conf'
        )
        lab.inside(r, "systemctl daemon-reload")
    idle = next(r for r, role in lab.roles().items() if role == IDLE)
    with subprocess.Popen(command, stdout=subprocess.DEVNULL) as update:
        moved = lab.until(150, lambda: lab.role(idle) == cables.ACTIVE)
        update.kill()
    say(moved, f"killed when router {idle} had the new version and was active")
    trial = "test -L /opt/routemox-old && echo trial"
    say(any(lab.inside(r, trial) for r in ROUTERS), "a version is on trial")
    again = subprocess.run(command, stdout=subprocess.DEVNULL, check=False).returncode
    say(again == 1, "another update is refused meanwhile")
    back = lab.until(260, lambda: not any(lab.inside(r, trial) for r in ROUTERS))
    say(back and lab.until(60, lab.in_step), f"the trial is over, and both are well: {lab.roles()}")
    after = {r: lab.inside(r, "cat /opt/routemox/BUILD /opt/routemox/VERSION") for r in ROUTERS}
    say(after == before, f"versions: {[v.split()[-1] for v in after.values()]}")
    for r in ROUTERS:
        lab.inside(r, f"rm {GUARD}/lab.conf; rmdir {GUARD}; systemctl daemon-reload")


def back(lab, command, before, kind):
    """After the update: back to the version before it, and to its settings if it does not understand those in use."""
    active = next(r for r, role in lab.roles().items() if role == cables.ACTIVE)
    was = lab.inside(active, "cat /etc/routemox/site.yaml")
    if kind == "unknown":
        text = was.replace("\ndns:\n", "\ndns:\n  lab: 1\n") if "\ndns:\n" in was else f"{was}dns: {{lab: 1}}\n"
        put = f"echo {base64.b64encode(text.encode()).decode()} | base64 -d >/root/lab.yaml"
        lab.inside(active, f"{put} && {COMMAND} change /root/lab.yaml --label lab && {COMMAND} confirm")
        say("lab: 1" in lab.inside(active, "cat /etc/routemox/site.yaml"), "a new setting is in use")
        lab.until(60, lab.in_step)
    began = time.time()
    done = subprocess.run((command[0], "back", "--yes", *OURS), capture_output=True, text=True, check=False)
    print("".join(f"    {x}\n" for x in done.stdout.splitlines()[-30:]))
    say(done.returncode == 0, f"back: exit code {done.returncode} after {round(time.time() - began)} s")
    after = {r: lab.inside(r, "cat /opt/routemox/BUILD /opt/routemox/VERSION") for r in ROUTERS}
    say(after == before, f"versions: {[v.split()[-1] for v in after.values()]}")
    say(all(lab.inside(r, "cat /etc/routemox/site.yaml") == was for r in ROUTERS), "the settings are those from before")


def main():
    other, kind = sys.argv[1:]
    os.environ["OTHER"] = other  # for outdated.py
    lab = Lab(other)
    before = {r: lab.inside(r, "cat /opt/routemox/BUILD /opt/routemox/VERSION") for r in ROUTERS}
    server = subprocess.Popen(("pct", "exec", str(PROVIDER), "--", "python3", "-c", SERVER))
    try:
        with tempfile.TemporaryDirectory(prefix="routemox-new-") as folder:
            new = Path(folder) / "routemox"
            shutil.copytree(HERE, new)
            debian, number = (HERE / "VERSION").read_text().strip().split(".")
            (new / "VERSION").write_text(f"{debian}.{int(number) + (kind not in ('good', 'outdated'))}\n")
            with (new / "routemox/release.py").open("a") as file:
                file.write(f"# {time.time()}\n")  # so it is another version, also after another one of these tests
            if kind in BREAK:
                file, old, changed = BREAK[kind]
                text = (new / file).read_text()
                if old not in text:
                    sys.exit(f"FAILED {file} has changed; correct this script")
                (new / file).write_text(text.replace(old, changed))
            say(lab.until(60, lab.in_step), f"start: {lab.roles()}")
            if kind == "outdated":
                active = next(r for r, role in lab.roles().items() if role == cables.ACTIVE)
                outdated.replace(active)
                say(lab.until(30, lambda: outdated.report(active).get("stale")), f"router {active} is outdated")
            traffic = Traffic(SECONDS[kind])
            traffic.mark(f"update: {kind}", 65 if kind == "internet" else 5)  # it waits 30 s for the internet
            began = time.time()
            command = (str(new / "install"), "update", "--yes", *OURS)
            if kind == "cut":
                cut(lab, command, before)
                print(f"   it took {round(time.time() - began)} s until both had put themselves right")
                traffic.report()
                return 1 if cables.failed else 0
            done = subprocess.run(command, capture_output=True, text=True, check=False)
            print(
                f"    {round(time.time() - began)} s\n" + "".join(f"    {x}\n" for x in done.stdout.splitlines()[-24:])
            )
        say((done.returncode == 0) == (kind in WORKS), f"exit code {done.returncode}")
        after = {r: lab.inside(r, "cat /opt/routemox/BUILD /opt/routemox/VERSION") for r in ROUTERS}
        say((after == before) == (kind not in WORKS), f"versions: {[v.split()[-1] for v in after.values()]}")
        say(lab.until(60, lab.in_step), f"both are well: {lab.roles()}")
        if kind in ("back", "unknown"):
            back(lab, (str(HERE / "install"),), before, kind)
            say(lab.until(60, lab.in_step), f"both are well: {lab.roles()}")
        traffic.report()
    finally:
        server.kill()
        subprocess.run(("pct", "exec", str(PROVIDER), "--", "pkill", "-f", "7007"), check=False)
    return 1 if cables.failed else 0


if __name__ == "__main__":
    sys.exit(main())
