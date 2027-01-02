"""Run tests of the lab one after the other, and look at the lab before and after each.

  python3 -B lab/run.py                     list the tests
  python3 -B lab/run.py drill changes       these
  python3 -B lab/run.py all                 all that need nothing but the lab

Run on the Proxmox host, with OTHER=HOST before it if router b is on another host. Before each test, lab/ready.py puts
the lab right; if it cannot, the test does not run. Afterwards it says what the test left behind. What a test prints
goes to /var/log/routemox-lab/TEST.txt. The last lines are the results, each with OK or FAILED.
"""

import os
import re
import subprocess
import sys
import time
from pathlib import Path

import ready

HERE = Path(__file__).resolve().parent
# What each needs besides a lab that is ready. None: nothing. These run with `all`
TESTS = {
    "drill": None,
    "changes": None,
    "blocks": None,
    "addresses": None,
    "fixed": None,
    "services": None,
    "blocking": None,
    "clients": None,
    "discovery": None,
    "letters": None,
    "signin": None,
    "monitoring": None,
    "journal": None,
    "intercept": None,
    "tunnel": None,
    "copies": None,
    "forced": None,
    "gateway": None,
    "inward": None,
    "attackers": None,
    "pausing": None,
    "refused": None,
    "sources": None,
    "upkeep": None,
    "outdated": None,
    "leak": None,
    "remote": "a Tailscale account of your own, and a sign-in of each router",
    "cables": "the second host's name and a test: python3 -B lab/cables.py NAME TEST",
    "update": "the second host's name and a test: python3 -B lab/update.py NAME TEST",
    "again": "the second host's name and a test: python3 -B lab/again.py NAME TEST",
    "certificate": "your own computer: python3 -B lab/certificate.py root@HOST",
}
NO_TESTS = {"hosts", "lab", "names", "page", "ready", "run"}
LONGEST_SECONDS = 1200
LOGS = Path("/var/log/routemox-lab")


def judge(code, printed):
    """(did it pass, in a few words). One that says nothing has not tested anything, whatever its exit code is."""
    good, bad = (len(re.findall(rf"^{word}\b", printed, re.M)) for word in ("OK", "FAILED"))
    return not code and not bad and good > 0, f"{good} OK, {bad} FAILED, exit {code}"


def one(name):
    """(did it pass, what there is to say)"""
    if ready.problems():
        if not ready.containers():
            ready.repair()
        if left := ready.problems():
            return False, "not run, because the lab is not ready: " + "; ".join(left)
    began = time.monotonic()
    command = (sys.executable, "-B", str(HERE / f"{name}.py"))
    try:
        done = subprocess.run(
            command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False, timeout=LONGEST_SECONDS
        )
        code, printed = done.returncode, done.stdout
    except subprocess.TimeoutExpired as error:
        code, printed = 124, (error.stdout or b"").decode(errors="replace")
    LOGS.mkdir(exist_ok=True)
    (LOGS / f"{name}.txt").write_text(printed)
    passed, said = judge(code, printed)
    ready.calm(30)
    left = ready.problems()
    return passed, f"{said}, {time.monotonic() - began:.0f} s" + (f". It left: {'; '.join(left)}" if left else "")


def safely(name):
    """A mistake in looking at the lab is a failure of this test. The results of the others stay."""
    print(f"{name} …", flush=True)
    try:
        return one(name)
    except (Exception, SystemExit) as error:  # noqa: BLE001
        return False, f"stopped: {type(error).__name__} {error}"


def main():
    wanted = sys.argv[1:]
    if wanted == ["all"]:
        wanted = [name for name, needs in TESTS.items() if needs is None]
    if not wanted or any(TESTS.get(name, "unknown") for name in wanted):
        print(*(f"{name:<12} {needs or ''}".rstrip() for name, needs in TESTS.items()), sep="\n")
        return bool(wanted)
    try:
        with ready.alone():
            results = {name: safely(name) for name in wanted}
    except BlockingIOError:
        print("FAILED other tests are running")
        return True
    for name, (passed, said) in results.items():
        print(f"{'OK' if passed else 'FAILED'} {name}: {said}")
    return not all(passed for passed, _ in results.values())


if __name__ == "__main__":
    os.chdir(HERE.parent)
    sys.exit(main())
