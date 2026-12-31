"""One router of the pair is lost: make it again, or change the other one alone. Up to 12 minutes for each test.

  python3 -B lab/again.py OTHER a         router a is removed and made again beside router b
  python3 -B lab/again.py OTHER b         router b beside router a
  python3 -B lab/again.py OTHER cut       the same, after a first try that was cut off just before the last steps
  python3 -B lab/again.py OTHER one       router a goes on alone, with settings for one router. Then router b is added
  python3 -B lab/again.py OTHER alone     router a gets a new version and the old one back, while router b is off
  python3 -B lab/again.py OTHER around    which devices have an address that the routers need, on the lab's bridge

Run on the Proxmox host with router a; OTHER has router b. The lab must be wired as in setup 4 (lab/names.py). The first
four remove a router: what only it had is lost, such as its sign-in to Tailscale. If one of them ends early, remove what
is left of that router and add it with ./install. Each line starts with OK or FAILED.
"""

import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import cables  # noqa: E402
from cables import Lab, Traffic, say  # noqa: E402
from drill import HOME, PROVIDER, ROUTERS, SERVER, pct, sh  # noqa: E402
from names import ACTIVE, COMMAND, HOME_GATEWAY, HOME_NET, IDLE, INSIDE, mine, strangers  # noqa: E402

from routemox.installer import around  # noqa: E402

LONGEST = 600  # seconds for making a router, connecting it, and a handover
ABOUT = """
import json, sys
sys.path.insert(0, "/opt/routemox")
from routemox.change import Changes
c = Changes(sys.argv[1])
print(json.dumps({
    "all": c.digest(),
    "files": {name: file["sha"] for name, file in c.private().items()},
    "history": c.history.ids(),
    "kind": c.history.newest() and c.history.newest().kind,
    "settings": c.text(),
    "routers": len(c.site().routers),
    "domain": c.site().domain,
}))
"""
ALTER = f"""
import subprocess, sys
sys.path.insert(0, "/opt/routemox")
from pathlib import Path
from routemox import settings
raw = settings.read(Path("/etc/routemox/site.yaml").read_text())
if sys.argv[1] == "one":
    Path("/etc/routemox/site.yaml").write_text(settings.write(raw | {{"routers": 1}}))
    subprocess.run(("{COMMAND}", "setup", "--router", "a", "--chosen"), check=True)
else:
    Path("/root/again.yaml").write_text(settings.write(raw | {{"domain": sys.argv[1]}}))
    subprocess.run(("{COMMAND}", "change", "/root/again.yaml", "--anyway"), check=True)
    subprocess.run(("{COMMAND}", "confirm"), check=True)
"""


def other(router):
    return "b" if router == "a" else "a"


def need(ok, what):
    """For what everything after it depends on"""
    say(ok, what)
    if not ok:
        sys.exit("this test ends here")


def about(router):
    """What this router has: settings, history, and the files that both must have alike"""
    said = sh(*pct("exec", ROUTERS[router], "python3", "-B", "-c", ABOUT, router))
    if not said:
        sys.exit(f"FAILED router {router} does not answer")
    return json.loads(said)


def alter(router, what):
    """what: "one" for settings with one router, or another domain"""
    sh(*pct("exec", ROUTERS[router], "python3", "-B", "-c", ALTER, what))


def config(router):
    """The settings of its container"""
    text = sh(*pct("config", ROUTERS[router]))
    return dict(line.split(": ", 1) for line in text.splitlines() if ": " in line)


def started(router):
    """When its container started"""
    return sh(*pct("exec", ROUTERS[router], "stat", "-c", "%Y", "/proc/1")).strip()


def cards(router):
    """How it is connected. Only the MAC address of the WAN card must stay."""
    found = {k: v for k, v in config(router).items() if re.fullmatch(r"net\d", k)}
    return {k: v if k == "net0" else re.sub(r"hwaddr=[^,]*,", "", v) for k, v in found.items()}


def ours(router):
    """Only the lab's own container: other pairs have the same names and tags, but not this bridge."""
    has = config(router)
    named = has.get("hostname") == f"routemox-{router}" and has.get("tags") == "routemox"
    if not named or f"bridge={INSIDE}," not in has.get("net1", ""):
        sys.exit(f"FAILED {ROUTERS[router]} is not the lab's router {router}")


def remove(router):
    ours(router)
    sh(*pct("stop", ROUTERS[router]))
    sh(*pct("destroy", ROUTERS[router], "--force"))
    end = time.monotonic() + 10
    while (left := list(Path("/etc/pve/nodes").glob(f"*/lxc/{ROUTERS[router]}.conf"))) and time.monotonic() < end:
        time.sleep(0.5)
    need(not left, f"router {router} is gone")


class Asking(threading.Thread):
    """A device that forgets its address and asks for one all the time."""

    def __init__(self, lab):
        super().__init__(daemon=True)
        self.lab, self.got, self.began, self.enough = lab, [], time.time(), threading.Event()

    def run(self):
        while not self.enough.is_set():
            if self.lab.gets_an_address():
                self.got.append(time.time())

    def report(self, most):
        self.enough.set()
        self.join()
        times = [self.began, *self.got, time.time()]
        longest = max(b - a for a, b in zip(times, times[1:], strict=False))
        say(self.got and longest < most, f"DHCP: {len(self.got)} answers, at most {longest:.0f} s without one")


def leases(router):
    """{address: MAC address}, from the files of its DHCP server. The last line about an address counts."""
    files = "/var/lib/kea/kea-leases4.csv.2 /var/lib/kea/kea-leases4.csv"
    text = sh(*pct("exec", ROUTERS[router], "sh", "-c", f"cat {files} 2>/dev/null"))
    last = {x[0]: x for x in (line.split(",") for line in text.splitlines()) if x[0][:1].isdigit()}
    return {a: x[1] for a, x in last.items() if x[9] == "0" and x[3] != "0" and int(x[4]) > time.time()}


def answers(new, pair):
    """What a person types, line by line. An empty line takes the suggestion, which must be right. pair: the settings
    of the router that is left say that there are two"""
    host, bridge = mine()["other" if new == "b" else "host"], mine()["bridge"]
    file = f"/sys/class/net/{bridge}/bridge/vlan_filtering"
    remote = ("ssh", "-o", "BatchMode=yes", f"root@{host}") if new == "b" else ()
    aware = sh(*remote, "cat", file).strip()
    if aware not in ("0", "1"):
        sys.exit(f"FAILED {file} on {host} cannot be read")
    lines = [
        *(["y"] if pair else []),  # the other router is gone for good
        "4",
        *("", ""),  # the link of the router that is left: bridge and VLAN
        host,
        str(ROUTERS[new]),
        mine()["storage"],
        *(INSIDE, ""),  # WAN: the VLAN of the modem is suggested
        INSIDE,
        *(bridge, *(["-"] if aware == "1" else [])),  # downloads
        *("", ""),  # the link of the new one
    ]
    return "\n".join([*lines, ""])


def program(lab, router):
    """Where ./install runs: on the host with the router that is left."""
    if router == "a":
        return (str(HERE / "install"),)
    folder = lab.there("mktemp -d /tmp/routemox-again-XXXXXX").strip()
    if not folder:
        sys.exit("FAILED there is no folder on the other host")
    pack = ("tar", "-C", str(HERE), "--exclude=.venv", "-cf", "-", ".")
    packed = subprocess.run(pack, stdout=subprocess.PIPE, check=True).stdout
    subprocess.run((*lab.prefix, f"tar -xf - -C {folder}"), input=packed, check=True)
    return (*lab.prefix, f"{folder}/install")


def installs(command, *words, given=None):
    """(exit code, whether it stopped before the first step)"""
    began = time.time()
    done = subprocess.run((*command, *words), input=given, capture_output=True, text=True, check=False)
    told = [x for x in (done.stdout + done.stderr).splitlines() if x.startswith(("[", "STOP", "NOTE", "FAILED"))]
    print("".join(f"    {x[:200]}\n" for x in told[-24:]), end="")
    print(f"    exit code {done.returncode}, {time.time() - began:.0f} s", flush=True)
    return done.returncode, any(x.startswith("STOP") for x in told) and not any(x.startswith("[") for x in told)


def refuses(command, *words):
    return installs(command, *words) == (1, True)


def works(command, *words, given=None):
    return installs(command, *words, given=given)[0] == 0


def cut_off(command, given):
    """Ctrl+C at the first step for router a, on this host: it would get its new settings next."""
    there, reached = mine()["host"], False
    more = {"stdout": subprocess.PIPE, "stderr": subprocess.STDOUT, "text": True, "start_new_session": True}
    with subprocess.Popen((*command, "--yes"), stdin=subprocess.PIPE, **more) as process:
        process.stdin.write(given)
        process.stdin.close()
        for line in process.stdout:
            if line.startswith("[") and line.split("] ")[1].split()[0] == there:
                print(f"    cut off at: {line.strip()}")
                os.killpg(process.pid, signal.SIGINT)
                reached = True
                break
        process.stdout.read()
    need(reached and process.returncode == 1, f"the installation was cut off, exit code {process.returncode}")


def again(lab, new, cut=False, single=False):
    """Make router `new` again beside the other one, while a device uses the internet and asks for an address."""
    left = other(new)
    ours(left)
    need(lab.make_active(left), f"start: router {left} is active, and both are well")
    before, wires = about(left), cards(new)
    given, command = answers(new, pair=not single), program(lab, left)
    first, domain = before, f"again-{int(time.time())}.test"
    remove(new)
    if single:
        alter(left, "one")
        sh(*pct("set", ROUTERS[left], "--delete", "net2"))
        ran = started(left)
        sh(*pct("reboot", ROUTERS[left]))
        need(started(left) not in ("", ran), "it restarted")
        need(lab.until(60, lambda: lab.role(left) == ACTIVE), "the router that is left works")
        now = about(left)
        need(now["routers"] == 1 and "net2" not in config(left), "it is on its own")
        need(now["history"][-1] not in before["history"], "that is in the history")
        before = now
    if cut:
        parts = config(left)
        cut_off(command, given)
        off = all("link_down=1" in v for k, v in cards(new).items() if k != "net3")
        say(refuses(command, "connect", "--yes") and off, "the new router is not connected")
        same = about(left)["all"] == before["all"] and config(left) == parts
        say(lab.role(left) == ACTIVE and same, "nothing changed for the one that is left")
        remove(new)
    traffic, asking = Traffic(LONGEST), Asking(lab)
    asking.start()
    traffic.mark("the new router is made, and the other one restarts once", 20, least=3)
    need(works(command, "--yes", given=given), "the new router is made")
    sh(*pct("set", ROUTERS[new], "--onboot", "0"))
    say(lab.role(left) == ACTIVE and lab.role(new) not in ("", ACTIVE), f"only router {left} is active")
    made, apart = about(left), cards(new)
    say(apart.keys() == wires.keys() and all("link_down=1" in v for v in apart.values()), "the new one is disconnected")
    if single:
        say(made["routers"] == 2 and made["kind"] == "setup", "the settings are for two routers")
        same = made["settings"] == first["settings"]
        say(same and made["history"][-1] not in before["history"], "a new change, although an older one was the same")
    else:
        say(
            made["settings"] == before["settings"] and made["history"] == before["history"], "the other has what it had"
        )
    alter(left, domain)
    need(
        about(left)["domain"] == domain != first["domain"],
        "the settings are changed before the new router is connected",
    )
    traffic.mark("the new router is connected", 0.5)
    need(works(command, "connect", "--yes"), "it is connected")
    say(cards(new) == wires, "with the same cards as before")
    say(lab.until(60, lab.in_step), f"both are well: {lab.roles()}")
    say(lab.until(60, lambda: about(new)["all"] == about(left)["all"]), "both have the same, histories included")
    has = about(new)
    say(has["domain"] == domain, "the new router uses the newest settings")
    files = before["files"].items()
    say(
        "secrets/accounts.json" in before["files"] and files <= has["files"].items(),
        "it has the accounts, certificates and keys from before",
    )
    say(lab.until(30, lambda: leases(new) == leases(left) != {}), f"both know the same {len(leases(left))} leases")
    traffic.mark(f"router {new} becomes active", 5)
    say("MOVED" in lab.inside(left, f"{COMMAND} handover"), "a handover to the new router")
    say(lab.until(10, lambda: lab.roles() == {new: ACTIVE, left: IDLE}), f"roles: {lab.roles()}")
    say(lab.until(60, lab.in_step), "both are well")
    count = len(asking.got)
    say(lab.until(60, lambda: len(asking.got) > count + 1), "a device gets an address after it too")
    asking.report(45)
    traffic.report(done=time.time())
    alter(new, first["domain"])
    say(lab.until(60, lambda: about(left)["domain"] == first["domain"] and lab.in_step()), "the domain is as before")
    if left == "b":
        lab.there(f"rm -r {Path(command[-1]).parent}")


def version(router):
    return sh(*pct("exec", ROUTERS[router], "cat", "/opt/routemox/BUILD", "/opt/routemox/VERSION")).split()


def versions():
    found = {r: version(r) for r in ROUTERS}
    if any(len(v) != 2 for v in found.values()):
        sys.exit(f"FAILED the versions cannot be read: {found}")
    return found


def alone(lab):
    ours("a")
    ours("b")
    need(lab.make_active("a"), "start: router a is active, and both are well")
    old = versions()
    need(old["a"] == old["b"], f"both have version {old['a'][1]}")

    def off():
        sh(*pct("shutdown", ROUTERS["b"], "--timeout", "40"))
        need("stopped" in sh(*pct("status", ROUTERS["b"])), "router b is off")

    def on():
        sh(*pct("start", ROUTERS["b"]))
        need(lab.until(90, lab.in_step), f"router b is on again, and both are well: {lab.roles()}")

    with tempfile.TemporaryDirectory(prefix="routemox-new-") as folder:
        new = Path(folder) / "routemox"
        shutil.copytree(HERE, new, ignore=shutil.ignore_patterns(".venv"))
        debian, number = (HERE / "VERSION").read_text().strip().split(".")
        (new / "VERSION").write_text(f"{debian}.{int(number) + 1}\n")
        command = (str(new / "install"),)
        try:
            one = ("--alone", "--container", str(ROUTERS["a"]))
            say(refuses(command, "update", "--yes", *one), "refused while the other router runs")
            off()
            say(refuses(command, "update", "--yes"), "refused without --alone")
            say(version("a") == old["a"], "nothing changed")
            for what, then in (("update", "a new version"), ("back", "the version from before")):
                traffic = Traffic(150)
                traffic.mark(f"the router gets {then} alone", 25, least=3)
                need(works(command, what, "--yes", "--alone"), f"{what} alone")
                say((version("a") == old["a"]) == (what == "back"), f"it has {then}")
                say(lab.role("a") == ACTIVE, "it is active")
                traffic.report(done=time.time())
                on()
                now = versions()
                say(now["a"] != now["b"], "router b has another version")
                need(works(command, what, "--yes"), f"{what} for the other one")
                now = versions()
                say(now["a"] == now["b"] and (now == old) == (what == "back"), f"both have version {now['a'][1]}")
                need(lab.make_active("a"), "router a is active, and both are well")
                if what == "update":
                    off()
        finally:
            sh(*pct("start", ROUTERS["b"]))


def look_around(lab):
    """The home network of the lab is untagged on this bridge, so this host is asked to look there."""
    address = sh("pct", "exec", str(HOME), "--", "hostname", "-I").split()
    mac = sh("pct", "exec", str(HOME), "--", "cat", "/sys/class/net/eth0/address").strip()
    need(address and mac, "the device has an address")
    here = {"network": f"{HOME_NET}.0/24", "card": INSIDE, "gateway": HOME_GATEWAY}
    routers, free = {HOME_GATEWAY, f"{HOME_NET}.2", f"{HOME_NET}.3"}, f"{HOME_NET}.250"
    found = around.who_has(here, [*routers, address[0], free])
    say(set(found) == {*routers, address[0]}, f"these answer: {sorted(found)}")
    say(found.get(address[0]) == mac, "with the right MAC address")
    stops = around.in_the_way(here, {address[0]: "router a", free: "router b"})
    say([p.where for p in stops] == ["router a"] and stops[0].stops, "only the address in use stops an installation")
    devices, _ = around.read("\n".join(around.listing(here, guests=[mac], name_of=lambda _: "")))
    say((mac, address[0]) in {(d.mac, d.address) for d in devices}, "the list of devices has the device")
    say(devices and HOME_GATEWAY not in {d.address for d in devices}, "and not the gateway")
    say(around.who_has(here | {"network": "192.0.2.0/24"}, address[:1]) == {}, "nobody is asked outside that network")


TESTS = {
    "a": lambda lab: again(lab, "a"),
    "b": lambda lab: again(lab, "b"),
    "cut": lambda lab: again(lab, "b", cut=True),
    "one": lambda lab: again(lab, "b", single=True),
    "alone": alone,
    "around": look_around,
}


def main():
    if len(sys.argv) != 3 or sys.argv[2] not in TESTS:
        sys.exit(__doc__)
    if sys.argv[1] != mine()["other"]:
        sys.exit("FAILED OTHER must be the second host in lab.json")
    # Making a router again needs the questions of the install script, which looks at all routers of the cluster.
    if others := strangers():
        sys.exit(f"FAILED this cluster has other Routemox routers, and this test could change them: {others}")
    if signal.getsignal(signal.SIGINT) == signal.SIG_IGN:
        sys.exit("FAILED Ctrl+C is turned off here, as for a job that a script starts with &")
    os.environ["OTHER"] = sys.argv[1]
    lab = Lab(sys.argv[1])
    server = subprocess.Popen(("pct", "exec", str(PROVIDER), "--", "python3", "-c", SERVER))
    try:
        TESTS[sys.argv[2]](lab)
    finally:
        server.kill()
        subprocess.run(("pct", "exec", str(PROVIDER), "--", "pkill", "-f", "7007"), check=False)
    return 1 if cables.failed else 0


if __name__ == "__main__":
    sys.exit(main())
