"""The numbers, names and addresses of the lab, in one place, and the answers for the install script.

  python3 -B lab/names.py routers       the container numbers of router a and router b
  python3 -B lab/names.py command       where the program is in a container
  python3 -B lab/names.py answers 1     one router
  python3 -B lab/names.py answers 2     two routers on one host
  python3 -B lab/names.py answers 3     on two hosts
  python3 -B lab/names.py answers 4     on two hosts, with the modem and the link on VLANs of the inside network

What is different at each place is outside this repository, in ~/.config/routemox/lab.json. lab/push.sh copies it to
the host:

  {"host": "pve1", "other": "pve2", "bridge": "vmbr0", "storage": "local-zfs"}

`bridge` has the real internet, with DHCP. `other` is only needed for two hosts.
"""

import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from routemox.handover import ACTIVE, IDLE  # noqa: E402, F401 - for the other lab scripts
from routemox.installer.plan import TAG  # noqa: E402
from routemox.machine import COMMAND  # noqa: E402

MINE = Path.home() / ".config/routemox/lab.json"
PROVIDER, HOME, GUEST = 9101, 9104, 9105
ROUTERS = {"a": 9102, "b": 9103}
# The install script finds every Routemox router in the cluster, the real ones too. Every call for the lab says these.
OURS = tuple(word for number in ROUTERS.values() for word in ("--container", str(number)))
WAN, INSIDE, SYNC = "rmx-wan", "rmx-in", "rmx-sync"
WAN_MAC = "02:52:4d:58:00:01"
SITE = "10.77"  # the first two numbers of every inside address
HOME_NET, GUEST_NET = f"{SITE}.10", f"{SITE}.30"
HOME_GATEWAY, GUEST_GATEWAY = f"{HOME_NET}.1", f"{GUEST_NET}.1"
GUEST_VLAN = 30
MODEM_VLAN, LINK_VLAN = 4000, 3999  # setup 4


class Mine(dict):
    def __missing__(self, key):
        sys.exit(f'{MINE} has no "{key}". What belongs in it is at the top of lab/names.py')


def mine():
    try:
        return Mine({k: v for k, v in dict(json.loads(MINE.read_text())).items() if v and isinstance(v, str)})
    except OSError:
        sys.exit(f"{MINE} is missing. What belongs in it is at the top of lab/names.py")
    except (ValueError, TypeError):  # TypeError: valid, but only a number or a word
        sys.exit(f"{MINE} is damaged. What belongs in it is at the top of lab/names.py")


def strangers(nodes=Path("/etc/pve/nodes")):
    """Routemox routers in this cluster that are not the lab's: {number: the host}"""
    found = {}
    for file in nodes.glob("*/lxc/*.conf"):
        now = file.read_text().split("\n[")[0]  # what follows are snapshots
        tags = next((line.split(":", 1)[1] for line in now.splitlines() if line.startswith("tags:")), "")
        if TAG in re.split(r"[;,\s]+", tags) and int(file.stem) not in ROUTERS.values():
            found[int(file.stem)] = file.parts[-3]
    return found


def answers(setup, mine):
    """What ./install --answers reads. mine: see above"""
    hosts = (mine["host"], mine["other"] if setup > 2 else mine["host"])
    apart = {"wan": {"bridge": WAN}, "sync": {"bridge": SYNC}}
    if setup == 4:
        apart = {"wan": {"bridge": INSIDE, "vlan": MODEM_VLAN}, "sync": {"bridge": INSIDE, "vlan": LINK_VLAN}}
    if setup == 1:
        del apart["sync"]
    places = [
        {
            **{"router": router, "host": host, "container": ROUTERS[router], "storage": mine["storage"]},
            **{"inside": {"bridge": INSIDE}, "downloads": {"bridge": mine["bridge"]}, **apart},
        }
        for router, host in zip(ROUTERS, hosts, strict=True)
    ][: 1 if setup == 1 else 2]
    site = {
        "routers": len(places),
        "connections": {"main": {"mac": WAN_MAC}},
        "inside_addresses": f"{SITE}.0.0/16",
        "ipv6_local_prefix": "fd77:7777:7777::/48",
        "networks": {
            "home": {"vlan": "untagged", "third_octet": 10, "ipv6_subnet": 0, "web_page": True},
            "guest": {"vlan": GUEST_VLAN, "third_octet": 30, "ipv6_subnet": 1},
        },
        **({"reserved_vlans": [LINK_VLAN, MODEM_VLAN]} if setup == 4 else {}),
    }
    return {"setup": setup, "start_with_host": False, "places": places, "site": site}


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["routers"]:
            print(*ROUTERS.values())
        case ["command"]:
            print(COMMAND)
        case ["answers", "1" | "2" | "3" | "4" as setup]:
            print(json.dumps(answers(int(setup), mine()), indent=2))
        case _:
            sys.exit(__doc__)
