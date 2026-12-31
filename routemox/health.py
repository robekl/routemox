"""The health check. keepalived runs it every 2 seconds; two failures in a row make this router step aside, provided the
other one is well. If both have a problem, for example after a bad update, the active one stays: a router without DHCP
or DNS is much better than none. Only without a firewall is it never active. A router that someone chose in spite of its
fault stays too (`FORCED`).

It runs on its own, without the rest of Routemox, so that it starts quickly. It looks only at this router: the internet
being down is not a failure here, because the other router would usually be no better off.
"""

import contextlib
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

FACTS = Path("/etc/routemox/live.json")
KEA = "/run/kea/kea4-ctrl-socket"
SECONDS = 1.0
NFT_SECONDS = 5
PARTNER = Path("/run/routemox/partner.json")
FORCED = Path("/run/routemox/forced")  # see `choose` in live.py
LOADING = "/run/routemox/dns-loading"
LONGEST_LOADING = 120  # seconds; a later end comes from a wrong clock
FRESH_SECONDS = 3  # the same as in handover.py, checked by a test


def firewall():
    try:
        done = subprocess.run(
            ("/usr/sbin/nft", "list", "tables"), capture_output=True, text=True, check=False, timeout=NFT_SECONDS
        )
    except subprocess.TimeoutExpired:  # a change of the role waits for this answer
        return False
    return "table inet routemox" in done.stdout.splitlines()


def question(name):
    """A DNS query for one IPv4 address (RFC 1035, section 4.1)."""
    labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
    return os.urandom(2) + b"\1\0\0\1\0\0\0\0\0\0" + labels + b"\0\0\1\0\1"


def dns(name, server=("127.0.0.1", 53)):
    """The router's own name, so no other server is needed for the answer."""
    asked = question(name)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(SECONDS)
        s.sendto(asked, server)
        answer = s.recv(512)
    # the same number, no error, and at least one record
    return answer[:2] == asked[:2] and answer[3] & 15 == 0 and int.from_bytes(answer[6:8], "big") > 0


@contextlib.contextmanager
def dns_is_loading(seconds, root=Path("/")):
    """While Unbound reads a long list, some questions wait. That is no reason to give up the role: two checks in a row
    that fail do that at once, whatever the hold file says (keepalived.conf(5), vrrp_script without a weight). The end
    is written down, so a program that is stopped here hides a real fault only until then. Each load has a file of its
    own, because a new list and new settings may be loaded at the same time."""
    file = root / LOADING.lstrip("/") / os.urandom(8).hex()
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(str(time.time() + seconds))
    try:
        yield
    finally:
        file.unlink(missing_ok=True)


def loading(now, folder=None):
    with contextlib.suppress(OSError):  # there is none
        for file in Path(folder or LOADING).iterdir():
            with contextlib.suppress(OSError, ValueError):  # it is just being written or removed
                if 0 < float(file.read_text()) - now <= LONGEST_LOADING:
                    return True
    return False


def dns_or_loading(name):
    """dns(), but not while it is loading."""
    return loading(time.time()) or dns(name)


def code(name):
    """What the DNS server here says about a name: 0 if it exists, 3 if not, or None without an answer."""
    asked = question(name)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(5)
            s.sendto(asked, ("127.0.0.1", 53))
            answer = s.recv(4096)
    except OSError:
        return None
    return answer[3] & 15 if answer[:2] == asked[:2] and answer[3] & 15 in (0, 3) else None


def kea(command, path=KEA, **arguments):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(SECONDS)
        s.connect(path)
        s.sendall(json.dumps({"command": command, **({"arguments": arguments} if arguments else {})}).encode())
        s.shutdown(socket.SHUT_WR)
        answer = b""
        while part := s.recv(65536):
            answer += part
    return json.loads(answer)


def dhcp(path=KEA):
    return kea("version-get", path)["result"] == 0


def failures(checks):
    """The names of the checks that do not pass. One that breaks or takes too long does not pass."""
    failed = []
    for name, check in checks.items():
        try:
            if not check():
                failed.append(name)
        except (OSError, ValueError, KeyError):
            failed.append(name)
    return failed


def well(partner, now):
    """Could the other router take over? partner: its last report, with the time it was heard."""
    return bool(
        partner
        and 0 <= now - partner["at"] <= FRESH_SECONDS
        and partner.get("role") in ("MASTER", "BACKUP")
        and not partner.get("failed")
    )


def partner(path=PARTNER):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return None


def main():
    name = json.loads(FACTS.read_text())["name"]
    failed = failures({"firewall": firewall, "dns": lambda: dns_or_loading(name), "dhcp": dhcp})
    print(" ".join(failed) or "ok")
    gives_up = failed and not FORCED.exists() and well(partner(), time.time())
    return 1 if "firewall" in failed or gives_up else 0


if __name__ == "__main__":
    sys.exit(main())
