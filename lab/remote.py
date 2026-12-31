"""Tailscale on the lab routers: one name that leads to the active router. About 2 minutes after the sign-ins.

  OTHER=HOST python3 -B lab/remote.py       without OTHER if both routers are on one host

Run on the Proxmox host. It needs a Tailscale account that is prepared as docs/tailscale.md says, best one for tests
only. The first time, it prints links to sign in the two routers and the lab's guest, and waits. Each line starts with
OK or FAILED. At the end, the settings are as before. The three devices stay in the account until you remove them there.
"""

import re
import subprocess
import sys
import time

import changes
from changes import inside, keep, say, settings, state, until
from names import ACTIVE, COMMAND, GUEST, HOME, HOME_NET, ROUTERS

SIGN_IN_SECONDS = 900
ASK = "import json; from routemox import settings, setup, tailscale as t; from pathlib import Path; "
ASK += "print(json.dumps(t.state(settings.load((Path('/') / setup.SITE).read_text()))))"
# without a network card of its own, as on the routers. Programs reach Tailscale through the port 1055
CLIENT = r"""
set -e
if [ ! -x /usr/bin/tailscale ]; then
  mkdir -p /etc/default
  printf 'PORT="0"\nFLAGS="--tun=userspace-networking --socks5-server=127.0.0.1:1055"\nTS_NO_LOGS_NO_SUPPORT=true\n' \
    >/etc/default/tailscaled
  python3 - <<'P'
import urllib.request, pathlib
source = "https://pkgs.tailscale.com/stable/debian/trixie"
for end, file in ((".noarmor.gpg", "/usr/share/keyrings/tailscale-archive-keyring.gpg"),
                  (".tailscale-keyring.list", "/etc/apt/sources.list.d/tailscale.list")):
    pathlib.Path(file).write_bytes(urllib.request.urlopen(source + end, timeout=30).read())
P
  apt-get -qq update
  DEBIAN_FRONTEND=noninteractive apt-get install -qq -y -o Dpkg::Options::=--force-confold tailscale >/dev/null
fi
tailscale status >/dev/null 2>&1 && exit
tailscale up --accept-dns=false --timeout=10s 2>&1 | grep -o 'https://login[^ ]*' || true
"""
# in the home network: what the router should reach for somebody outside
SERVER = "import socket; s = socket.create_server(('', 7777)); c, _ = s.accept(); c.sendall(b'home'); c.close()"
# connects four times a second. Prints the answers, the tries in vain and the longest time without an answer
PROBE = r"""
import socket, ssl, struct, sys, threading, time
name, seconds = sys.argv[1], float(sys.argv[2])
start, found = time.time(), []
end = start + seconds
context = ssl.create_default_context()
context.check_hostname, context.verify_mode = False, ssl.CERT_NONE  # the built-in certificate
def one():
    good = False
    try:
        with socket.create_connection(("127.0.0.1", 1055), timeout=3) as s:
            reply = s.makefile("rb")  # reads exactly as much as asked for. In TLS, the server does not speak first
            s.sendall(b"\5\1\0")
            reply.read(2)
            s.sendall(b"\5\1\0\3" + bytes([len(name)]) + name.encode() + struct.pack("!H", 443))
            _, answer, _, kind = reply.read(4)
            length = {1: 4, 4: 16}.get(kind) or reply.read(1)[0]  # RFC 1928: an address, or a name of any length
            reply.read(length + 2)
            if answer == 0:
                with context.wrap_socket(s) as t:
                    t.sendall(b"GET / HTTP/1.0\r\n\r\n")
                    good = t.recv(20).startswith(b"HTTP")
    except (OSError, IndexError, ValueError):
        pass
    found.append((time.time(), good))
threads = []
while time.time() < end:
    threads.append(threading.Thread(target=one))
    threads[-1].start()
    time.sleep(0.25)
for t in threads:
    t.join()
answers = sorted(at for at, good in found if good)
longest = max(b - a for a, b in zip([start, *answers], [*answers, max([end, *answers])]))
print(len(answers), len(found) - len(answers), round(longest, 1))
"""


def tailscale(router):
    said = inside(ROUTERS[router], "env", "PYTHONPATH=/opt/routemox", "PYTHONDONTWRITEBYTECODE=1", "python3", "-c", ASK)
    return changes.json.loads(said.strip().splitlines()[-1]) if said.strip().startswith("{") else {"step": said[-200:]}


def signed_in(routers):
    shown, end = set(), time.monotonic() + SIGN_IN_SECONDS
    while time.monotonic() < end:
        now = {r: tailscale(r) for r in routers}
        for r, about in now.items():
            if about.get("link") and about["link"] not in shown:
                print(f"   sign in router {r}: {about['link']}", flush=True)
                shown.add(about["link"])
        if all(about["step"] == "ready" for about in now.values()):
            return now
        time.sleep(3)
    return now


CONNECT = """
import socket, sys
try: socket.create_connection((sys.argv[1], 22), 3); print("REACHED")
except OSError as error: print("NO-WAY", type(error).__name__)
"""


def ssh(name, *command, jump=None):
    """From the guest. Nothing but Tailscale leads from there to the home network."""
    options = ("BatchMode=yes", "ConnectTimeout=8", "StrictHostKeyChecking=accept-new", "HostKeyAlias=routemox")
    words = [w for o in (*options, "ProxyCommand=tailscale nc %h %p") for w in ("-o", o)]
    words = ("ssh", *words, "-i", "/root/remote-key")
    return inside(GUEST, *words, *(("-W", jump) if jump else ()), f"root@{name}", *command).strip()


def silence(name, seconds, meanwhile):
    """How long the name did not answer while something happened: (answers, tries in vain, seconds)"""
    command = ("pct", "exec", str(GUEST), "--", "python3", "-c", PROBE, name, str(seconds))
    probe = subprocess.Popen(command, stdout=subprocess.PIPE, stdin=subprocess.DEVNULL, text=True)
    time.sleep(3)
    meanwhile()
    good, bad, longest = probe.communicate()[0].split()
    return int(good), int(bad), float(longest)


def main():
    here = next((r for r in ROUTERS if state(r).get("role") == ACTIVE), None)
    if not say(here is not None, f"router {here} is active"):
        return 1
    there = next((r for r in ROUTERS if r != here and state(r)), None)
    before = inside(ROUTERS[here], COMMAND, "history").splitlines()[-1].split()[0]
    print(
        "".join(f"   sign in the guest: {link}" for link in inside(GUEST, "sh", "-c", CLIENT).splitlines()), flush=True
    )
    inside(GUEST, "sh", "-c", "rm -f /root/remote-key*; ssh-keygen -q -t ed25519 -N '' -f /root/remote-key")
    key, now = inside(GUEST, "cat", "/root/remote-key.pub").strip(), settings(here)
    on = {**now, "ssh": {"enabled": True, "keys": [key]}, "tailscale": {"enabled": True}}
    on["networks"] = {name: {**n, "ssh": False} for name, n in now["networks"].items()}  # so Tailscale is the only way
    try:
        said = keep(here, on, "Tailscale")
        say("KEPT" in said, f"Tailscale is on: {said.split()[:2]}")
        found = signed_in([r for r in ROUTERS if state(r)])
        if not say(all(about["step"] == "ready" for about in found.values()), f"every router is ready: {found}"):
            return 1
        name = found[here]["name"]
        say(
            until(60, lambda: ssh(name, "hostname").splitlines()[-1:] == [f"routemox-{here}"]),
            f"{name} is router {here}",
        )
        said = inside(GUEST, "python3", "-c", CONNECT, f"{HOME_NET}.1")
        say(said.startswith("NO-WAY"), f"without Tailscale, the guest network does not reach SSH: {said.strip()}")
        address = re.search(rf"{re.escape(HOME_NET)}\.\d+", inside(HOME, "ip", "-4", "-br", "address"))[0]
        server = subprocess.Popen(("pct", "exec", str(HOME), "--", "timeout", "30", "python3", "-c", SERVER))
        time.sleep(1)
        said = ssh(name, jump=f"{address}:7777")
        server.wait()
        say(said.endswith("home"), f"through the router to a device in the home network: {said[-60:]}")
        mapped = tuple(inside(ROUTERS[r], "ps", "-o", "user=", "-C", "tailscaled").strip() for r in found)
        say(all(user and user != "root" for user in mapped), f"it does not run as root: {mapped}")
        if there:
            result = silence(name, 20, lambda: inside(ROUTERS[here], COMMAND, "handover"))
            say(result[1] <= 4, f"a handover: {result[0]} answers, {result[1]} tries in vain, {result[2]} s")
            say(
                until(30, lambda: ssh(name, "hostname").splitlines()[-1:] == [f"routemox-{there}"]),
                f"now it is {there}",
            )
            here, there = there, here
        off = {**on, "tailscale": {"enabled": False}, "ssh": {"enabled": False, "keys": [key]}}
        keep(here, off, "Tailscale off")
        running = [r for r in found if inside(ROUTERS[r], "pgrep", "-x", "tailscaled").strip()]
        say(running == [], f"turned off, it runs nowhere: {running}")
        keep(here, on, "Tailscale on again")
        say(until(60, lambda: all(tailscale(r)["step"] == "ready" for r in found)), "on again, without a new sign-in")
    finally:
        inside(ROUTERS[here], COMMAND, "back", before)
        inside(ROUTERS[here], COMMAND, "confirm")
        say(not (settings(here).get("tailscale") or {}).get("enabled"), "the settings are as before")
        inside(GUEST, "sh", "-c", "rm -f /root/remote-key*")
    return 1 if changes.failed else 0


if __name__ == "__main__":
    sys.exit(main())
